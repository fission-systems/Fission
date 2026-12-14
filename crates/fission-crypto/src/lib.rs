//! Known cryptographic constants and a scanner that finds them in bytes.
//!
//! Most ciphers and hashes cannot be written without their constants: an S-box,
//! a round-constant table, an initial state, a CRC table. Finding those bytes in
//! an image names the algorithm without reading a line of code, and the
//! function that reads them is the one to look at first.
//!
//! This crate is a leaf: it knows nothing about binary formats. It turns a
//! constant into the bytes it has in memory and searches a byte window for
//! them; the caller supplies the window and maps an offset back to an address.
//!
//! The tables are computed, not typed in. The AES S-boxes come from the field
//! arithmetic that defines them, the CRC tables from their polynomials, and the
//! SHA-256 constants from the roots of primes that FIPS 180-4 defines them as,
//! so a typo cannot hide in a 1 KiB table. The tests pin each one to values
//! published in the standards. The 32-bit words and the short initial states
//! are written out.
//!
//! What this finds is a constant that is *present*. An implementation that
//! derives its table at run time, or splits a constant across instructions, has
//! nothing to find, and a hit says the bytes occur, not that the code on the
//! other side uses them as a cipher.

use std::sync::OnceLock;

/// How a constant is laid out in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// A table of bytes; byte order does not apply.
    Bytes,
    /// Printable text.
    Ascii,
    /// 32-bit words, least significant byte first.
    Le32,
    /// 32-bit words, most significant byte first.
    Be32,
}

impl Encoding {
    /// A short name for output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Ascii => "ascii",
            Self::Le32 => "le32",
            Self::Be32 => "be32",
        }
    }
}

/// One constant, as it appears in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// The algorithm or family the constant belongs to, e.g. `AES`.
    pub algorithm: &'static str,
    /// Which constant, e.g. `forward S-box`.
    pub constant: &'static str,
    pub encoding: Encoding,
    pub bytes: Vec<u8>,
}

impl Pattern {
    /// Whether this is a single 32-bit word, short enough to be an instruction
    /// operand. Everything else is a table, a state or a string.
    #[must_use]
    pub fn is_single_word(&self) -> bool {
        matches!(self.encoding, Encoding::Le32 | Encoding::Be32) && self.bytes.len() == 4
    }

    /// `AES: forward S-box`, with the word order when it is not the whole story.
    #[must_use]
    pub fn label(&self) -> String {
        match self.encoding {
            Encoding::Le32 | Encoding::Be32 => format!(
                "{}: {} ({})",
                self.algorithm,
                self.constant,
                self.encoding.as_str()
            ),
            Encoding::Bytes | Encoding::Ascii => {
                format!("{}: {}", self.algorithm, self.constant)
            }
        }
    }
}

/// A pattern found in a window.
#[derive(Clone, Copy, Debug)]
pub struct Finding<'a> {
    /// Offset of the first byte in the scanned window.
    pub offset: usize,
    pub pattern: &'a Pattern,
}

impl Finding<'_> {
    #[must_use]
    pub fn len(&self) -> usize {
        self.pattern.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pattern.bytes.is_empty()
    }
}

/// A table of `u32` words, found in either byte order. A single word is
/// searched in the binary's own order only: a 4-byte value read the wrong way
/// round is a coincidence, where a 1 KiB table is not.
struct Entry {
    algorithm: &'static str,
    constant: &'static str,
    kind: Kind,
}

enum Kind {
    Bytes(Vec<u8>),
    Ascii(&'static str),
    Words(Vec<u32>),
    Word(u32),
}

fn entries() -> Vec<Entry> {
    let (te0, td0) = aes_t_tables();
    let mut entries = vec![
        Entry {
            algorithm: "AES",
            constant: "forward S-box",
            kind: Kind::Bytes(aes_sbox().to_vec()),
        },
        Entry {
            algorithm: "AES",
            constant: "inverse S-box",
            kind: Kind::Bytes(aes_inverse_sbox().to_vec()),
        },
        Entry {
            algorithm: "AES",
            constant: "encryption T-table Te0",
            kind: Kind::Words(te0.to_vec()),
        },
        Entry {
            algorithm: "AES",
            constant: "decryption T-table Td0",
            kind: Kind::Words(td0.to_vec()),
        },
        Entry {
            algorithm: "CRC-32",
            constant: "table, reflected, polynomial 0xEDB88320",
            kind: Kind::Words(crc32_reflected(0xEDB8_8320).to_vec()),
        },
        Entry {
            algorithm: "CRC-32",
            constant: "table, MSB first, polynomial 0x04C11DB7",
            kind: Kind::Words(crc32_msb_first(0x04C1_1DB7).to_vec()),
        },
        Entry {
            algorithm: "CRC-32C",
            constant: "table, reflected, polynomial 0x82F63B78",
            kind: Kind::Words(crc32_reflected(0x82F6_3B78).to_vec()),
        },
        Entry {
            algorithm: "SHA-256",
            constant: "round constants K[0..64]",
            kind: Kind::Words(sha256_k().to_vec()),
        },
        Entry {
            algorithm: "SHA-256",
            constant: "initial state H[0..8]",
            kind: Kind::Words(sha256_h().to_vec()),
        },
        Entry {
            algorithm: "MD5",
            constant: "sine table T[0..64]",
            kind: Kind::Words(md5_t().to_vec()),
        },
        Entry {
            algorithm: "MD5",
            constant: "initial state A..D",
            kind: Kind::Words(vec![0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476]),
        },
        Entry {
            algorithm: "SHA-1",
            constant: "initial state H0..H4",
            kind: Kind::Words(vec![
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ]),
        },
        Entry {
            algorithm: "ChaCha / Salsa20",
            constant: "sigma \"expand 32-byte k\"",
            kind: Kind::Ascii("expand 32-byte k"),
        },
        Entry {
            algorithm: "ChaCha / Salsa20",
            constant: "tau \"expand 16-byte k\"",
            kind: Kind::Ascii("expand 16-byte k"),
        },
        Entry {
            algorithm: "Base64",
            constant: "standard alphabet",
            kind: Kind::Ascii("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
        },
        Entry {
            algorithm: "Base64",
            constant: "URL-safe alphabet",
            kind: Kind::Ascii("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),
        },
    ];
    // Distinctive 32-bit constants. These are what a compiler leaves as
    // instruction operands, so they turn up inside code as well as in tables.
    let words: &[(&str, &str, u32)] = &[
        (
            "MD5 / SHA-1 / RIPEMD-160",
            "initial state word 0x67452301",
            0x6745_2301,
        ),
        ("SHA-1", "initial state word H4 0xC3D2E1F0", 0xC3D2_E1F0),
        ("SHA-1", "round constant 0x5A827999", 0x5A82_7999),
        ("SHA-1", "round constant 0x6ED9EBA1", 0x6ED9_EBA1),
        ("SHA-1", "round constant 0x8F1BBCDC", 0x8F1B_BCDC),
        ("SHA-1", "round constant 0xCA62C1D6", 0xCA62_C1D6),
        // SHA-512 starts from the same fractions with twice the bits, so these
        // words are also the high halves of its H[0] and K[0].
        (
            "SHA-256 / SHA-512",
            "initial state word H0 0x6A09E667",
            0x6A09_E667,
        ),
        (
            "SHA-256 / SHA-512",
            "round constant K[0] 0x428A2F98",
            0x428A_2F98,
        ),
        ("MD5", "sine table word T[0] 0xD76AA478", 0xD76A_A478),
        (
            "TEA / XTEA / XXTEA",
            "delta 0x9E3779B9 (golden ratio)",
            0x9E37_79B9,
        ),
        (
            "TEA / XTEA / XXTEA",
            "delta 0x61C88647 (negated)",
            0x61C8_8647,
        ),
        ("RC5 / RC6", "magic constant P32 0xB7E15163", 0xB7E1_5163),
        ("MT19937", "matrix constant 0x9908B0DF", 0x9908_B0DF),
        (
            "MT19937",
            "initialization multiplier 1812433253",
            0x6C07_8965,
        ),
        ("MT19937", "tempering mask 0x9D2C5680", 0x9D2C_5680),
        ("MT19937", "tempering mask 0xEFC60000", 0xEFC6_0000),
    ];
    for &(algorithm, constant, word) in words {
        entries.push(Entry {
            algorithm,
            constant,
            kind: Kind::Word(word),
        });
    }
    entries
}

/// Every pattern, laid out for a binary of the given byte order.
///
/// Tables are included in both orders; a single word only in `big_endian`'s.
#[must_use]
pub fn patterns(big_endian: bool) -> Vec<Pattern> {
    fn encode(words: &[u32], big_endian: bool) -> Vec<u8> {
        words
            .iter()
            .flat_map(|word| {
                if big_endian {
                    word.to_be_bytes()
                } else {
                    word.to_le_bytes()
                }
            })
            .collect()
    }
    let mut out = Vec::new();
    for entry in entries() {
        let mut push = |encoding, bytes| {
            out.push(Pattern {
                algorithm: entry.algorithm,
                constant: entry.constant,
                encoding,
                bytes,
            });
        };
        match &entry.kind {
            Kind::Bytes(bytes) => push(Encoding::Bytes, bytes.clone()),
            Kind::Ascii(text) => push(Encoding::Ascii, text.as_bytes().to_vec()),
            Kind::Words(words) => {
                push(Encoding::Le32, encode(words, false));
                push(Encoding::Be32, encode(words, true));
            }
            Kind::Word(word) => {
                let order = if big_endian {
                    Encoding::Be32
                } else {
                    Encoding::Le32
                };
                push(order, encode(&[*word], big_endian));
            }
        }
    }
    out
}

/// The patterns for each byte order, built once.
#[must_use]
pub fn all_patterns(big_endian: bool) -> &'static [Pattern] {
    static LITTLE: OnceLock<Vec<Pattern>> = OnceLock::new();
    static BIG: OnceLock<Vec<Pattern>> = OnceLock::new();
    if big_endian {
        BIG.get_or_init(|| patterns(true))
    } else {
        LITTLE.get_or_init(|| patterns(false))
    }
}

/// The first `limit` places in `window` where one of `patterns` occurs, in
/// offset order.
///
/// A constant that lies wholly inside a longer finding is dropped: the first
/// word of the SHA-1 initial state is part of that state, not a second find.
///
/// One pass, holding only what it returns: a window made of nothing but one
/// constant must cost no more than any other window of the same size.
#[must_use]
pub fn scan<'a>(window: &[u8], patterns: &'a [Pattern], limit: usize) -> Vec<Finding<'a>> {
    let mut by_first_byte: Vec<Vec<&'a Pattern>> = vec![Vec::new(); 256];
    for pattern in patterns.iter().filter(|p| !p.bytes.is_empty()) {
        by_first_byte[usize::from(pattern.bytes[0])].push(pattern);
    }
    let mut kept: Vec<Finding<'a>> = Vec::new();
    // The furthest end of any finding that starts before `offset`. A finding
    // can only be covered by one that starts no later than it does.
    let mut reach = 0;
    for (offset, byte) in window.iter().enumerate() {
        if kept.len() >= limit {
            break;
        }
        let here = by_first_byte[usize::from(*byte)]
            .iter()
            .copied()
            .filter(|pattern| window[offset..].starts_with(&pattern.bytes));
        // Only the longest match at an offset can be uncovered.
        let Some(longest) = here.clone().map(|pattern| pattern.bytes.len()).max() else {
            continue;
        };
        if offset + longest > reach {
            kept.extend(
                here.filter(|pattern| pattern.bytes.len() == longest)
                    .map(|pattern| Finding { offset, pattern }),
            );
            reach = offset + longest;
        }
    }
    kept.truncate(limit);
    kept
}

/// Multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (FIPS 197, section 4.2).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    product
}

/// The AES S-box: the multiplicative inverse in GF(2^8), then the affine map
/// of FIPS 197 section 5.1.1.
fn aes_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    for (x, slot) in sbox.iter_mut().enumerate() {
        let x = x as u8;
        // The inverse is x^254; 0 maps to 0.
        let inverse = if x == 0 {
            0
        } else {
            let mut result = 1;
            let mut base = x;
            let mut exponent = 254u32;
            while exponent != 0 {
                if exponent & 1 != 0 {
                    result = gmul(result, base);
                }
                base = gmul(base, base);
                exponent >>= 1;
            }
            result
        };
        *slot = inverse
            ^ inverse.rotate_left(1)
            ^ inverse.rotate_left(2)
            ^ inverse.rotate_left(3)
            ^ inverse.rotate_left(4)
            ^ 0x63;
    }
    sbox
}

fn aes_inverse_sbox() -> [u8; 256] {
    let mut inverse = [0u8; 256];
    for (x, value) in aes_sbox().iter().enumerate() {
        inverse[usize::from(*value)] = x as u8;
    }
    inverse
}

/// The first of the four tables an implementation merges SubBytes and
/// MixColumns into. The other three are byte rotations of it.
fn aes_t_tables() -> ([u32; 256], [u32; 256]) {
    let sbox = aes_sbox();
    let inverse = aes_inverse_sbox();
    let mut te0 = [0u32; 256];
    let mut td0 = [0u32; 256];
    for x in 0..256 {
        let s = sbox[x];
        te0[x] = u32::from_be_bytes([gmul(s, 2), s, s, gmul(s, 3)]);
        let i = inverse[x];
        td0[x] = u32::from_be_bytes([gmul(i, 14), gmul(i, 9), gmul(i, 13), gmul(i, 11)]);
    }
    (te0, td0)
}

fn crc32_reflected(polynomial: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ polynomial
            } else {
                crc >> 1
            };
        }
        *slot = crc;
    }
    table
}

fn crc32_msb_first(polynomial: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = (i as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ polynomial
            } else {
                crc << 1
            };
        }
        *slot = crc;
    }
    table
}

fn first_primes<const N: usize>() -> [u32; N] {
    let mut primes = [0u32; N];
    let mut found = 0;
    let mut candidate = 2u32;
    while found < N {
        if (2..candidate)
            .take_while(|d| d * d <= candidate)
            .all(|d| candidate % d != 0)
        {
            primes[found] = candidate;
            found += 1;
        }
        candidate += 1;
    }
    primes
}

/// The largest `r` with `r^3 <= n`, for `n` below 2^108.
fn integer_cube_root(n: u128) -> u128 {
    let (mut low, mut high) = (0u128, 1u128 << 36);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if mid * mid * mid <= n {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

fn integer_square_root(n: u128) -> u128 {
    let (mut low, mut high) = (0u128, 1u128 << 40);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if mid * mid <= n {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// FIPS 180-4 section 4.2.2: the first 32 bits of the fractional parts of the
/// cube roots of the first 64 primes.
fn sha256_k() -> [u32; 64] {
    let mut k = [0u32; 64];
    for (slot, prime) in k.iter_mut().zip(first_primes::<64>()) {
        // floor(cbrt(p) * 2^32) = floor(cbrt(p * 2^96)); the low 32 bits are
        // the fractional part.
        *slot = integer_cube_root(u128::from(prime) << 96) as u32;
    }
    k
}

/// FIPS 180-4 section 5.3.3: the same, with square roots of the first 8.
fn sha256_h() -> [u32; 8] {
    let mut h = [0u32; 8];
    for (slot, prime) in h.iter_mut().zip(first_primes::<8>()) {
        *slot = integer_square_root(u128::from(prime) << 64) as u32;
    }
    h
}

/// RFC 1321 section 3.4: `T[i] = floor(2^32 * abs(sin(i)))`, i in radians.
fn md5_t() -> [u32; 64] {
    let mut t = [0u32; 64];
    for (i, slot) in t.iter_mut().enumerate() {
        *slot = ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(
        patterns: &'a [Pattern],
        algorithm: &str,
        constant: &str,
        encoding: Encoding,
    ) -> &'a Pattern {
        patterns
            .iter()
            .find(|p| {
                p.algorithm == algorithm
                    && p.constant.starts_with(constant)
                    && p.encoding == encoding
            })
            .unwrap_or_else(|| panic!("no pattern {algorithm}: {constant} ({encoding:?})"))
    }

    #[test]
    fn the_aes_sbox_is_the_one_in_fips_197() {
        let sbox = aes_sbox();
        // FIPS 197, figure 7: the first row and a few well-known cells.
        assert_eq!(
            sbox[..16],
            [
                0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
                0xab, 0x76
            ]
        );
        assert_eq!(
            sbox[0x53], 0xed,
            "the worked example of FIPS 197 section 5.1.1"
        );
        assert_eq!(sbox[0xff], 0x16);
        let inverse = aes_inverse_sbox();
        assert_eq!(inverse[..4], [0x52, 0x09, 0x6a, 0xd5]);
        assert_eq!(inverse[0xff], 0x7d);
        for x in 0..=255u8 {
            assert_eq!(inverse[usize::from(sbox[usize::from(x)])], x);
        }
    }

    #[test]
    fn the_aes_t_tables_are_the_published_first_entries() {
        let (te0, td0) = aes_t_tables();
        assert_eq!(te0[..3], [0xc663_63a5, 0xf87c_7c84, 0xee77_7799]);
        assert_eq!(td0[..3], [0x51f4_a750, 0x7e41_6553, 0x1a17_a4c3]);
        assert_eq!(te0[255], 0x2c16_163a);
    }

    #[test]
    fn the_crc_tables_match_their_polynomials() {
        let ieee = crc32_reflected(0xEDB8_8320);
        assert_eq!(ieee[..3], [0, 0x7707_3096, 0xee0e_612c]);
        assert_eq!(ieee[255], 0x2d02_ef8d);
        let castagnoli = crc32_reflected(0x82F6_3B78);
        assert_eq!(castagnoli[1], 0xf26b_8303);
        let msb = crc32_msb_first(0x04C1_1DB7);
        assert_eq!(msb[1], 0x04c1_1db7);
        assert_eq!(msb[255], 0xb1f7_40b4);
    }

    #[test]
    fn the_sha256_constants_are_the_roots_of_primes() {
        let k = sha256_k();
        assert_eq!(k[..4], [0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]);
        assert_eq!(k[63], 0xc671_78f2);
        let h = sha256_h();
        assert_eq!(h[0], 0x6a09_e667);
        assert_eq!(h[7], 0x5be0_cd19);
    }

    #[test]
    fn the_md5_table_is_the_sine_table_of_rfc_1321() {
        let t = md5_t();
        assert_eq!(t[..4], [0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee]);
        assert_eq!(t[63], 0xeb86_d391);
    }

    /// Every word of every computed table, not only the few spot-checked above.
    /// The digests are FNV-1a over the little-endian bytes, computed by an
    /// independent implementation (Python, decimal arithmetic for the roots
    /// and the sine series). The MD5 table depends on the platform's `sin`.
    #[test]
    fn every_computed_table_is_pinned_in_full() {
        fn fnv(bytes: impl IntoIterator<Item = u8>) -> u64 {
            bytes.into_iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
            })
        }
        fn words(table: &[u32]) -> u64 {
            fnv(table.iter().flat_map(|word| word.to_le_bytes()))
        }
        let (te0, td0) = aes_t_tables();
        assert_eq!(fnv(aes_sbox()), 0xe6e1_048e_f0bc_324d, "S-box");
        assert_eq!(fnv(aes_inverse_sbox()), 0x88d1_6589_b07d_3b39, "inverse");
        assert_eq!(words(&te0), 0x9ca3_a536_8014_62b5, "Te0");
        assert_eq!(words(&td0), 0x1de7_fbec_4868_5cf9, "Td0");
        assert_eq!(
            words(&crc32_reflected(0xEDB8_8320)),
            0x3060_3b4e_fa40_d505,
            "CRC-32 reflected"
        );
        assert_eq!(
            words(&crc32_msb_first(0x04C1_1DB7)),
            0xa136_b0a9_79c2_b9a5,
            "CRC-32 MSB first"
        );
        assert_eq!(
            words(&crc32_reflected(0x82F6_3B78)),
            0xc714_604d_6225_2085,
            "CRC-32C"
        );
        assert_eq!(words(&sha256_k()), 0x5e2b_dd62_6424_f8c3, "SHA-256 K");
        assert_eq!(words(&sha256_h()), 0xc9d1_f44c_aea8_59af, "SHA-256 H");
        assert_eq!(words(&md5_t()), 0x08a8_e8aa_a0b0_ec79, "MD5 T");
    }

    #[test]
    fn a_window_of_nothing_but_one_constant_is_scanned_in_one_pass() {
        // 400,000 findings. Comparing each with all the others does not end.
        const WORDS: usize = 400_000;
        let image = 0x9E37_79B9u32.to_le_bytes().repeat(WORDS);
        let patterns = patterns(false);
        assert_eq!(scan(&image, &patterns, usize::MAX).len(), WORDS);
        let first = scan(&image, &patterns, 3);
        let offsets: Vec<usize> = first.iter().map(|finding| finding.offset).collect();
        assert_eq!(offsets, [0, 4, 8]);
    }

    #[test]
    fn a_table_is_found_where_it_was_placed_and_only_there() {
        let patterns = patterns(false);
        let sbox = aes_sbox();
        let mut image = vec![0xAAu8; 700];
        image[300..556].copy_from_slice(&sbox);
        let found = scan(&image, &patterns, usize::MAX);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].offset, 300);
        assert_eq!(found[0].pattern.label(), "AES: forward S-box");
    }

    #[test]
    fn a_word_table_is_found_in_the_byte_order_it_was_written_in() {
        for big_endian in [false, true] {
            let patterns = patterns(false);
            let k: Vec<u8> = sha256_k()
                .iter()
                .flat_map(|w| {
                    if big_endian {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    }
                })
                .collect();
            let mut image = vec![0u8; 16];
            image.extend_from_slice(&k);
            let found = scan(&image, &patterns, usize::MAX);
            assert_eq!(found.len(), 1, "big_endian={big_endian}: {found:?}");
            assert_eq!(found[0].offset, 16);
            let expected = if big_endian { "(be32)" } else { "(le32)" };
            assert!(
                found[0].pattern.label().ends_with(expected),
                "{}",
                found[0].pattern.label()
            );
        }
    }

    #[test]
    fn a_constant_inside_a_longer_one_is_not_a_second_finding() {
        // The first SHA-1 state word is also a word on its own; the 20 bytes
        // are one find.
        let patterns = patterns(false);
        let state = find(&patterns, "SHA-1", "initial state H0", Encoding::Le32)
            .bytes
            .clone();
        let found = scan(&state, &patterns, usize::MAX);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].pattern.algorithm, "SHA-1");
        assert_eq!(found[0].len(), 20);
    }

    #[test]
    fn a_single_word_is_matched_in_the_binary_byte_order_only() {
        let delta = 0x9E37_79B9u32;
        let little = patterns(false);
        assert_eq!(scan(&delta.to_le_bytes(), &little, usize::MAX).len(), 1);
        assert!(scan(&delta.to_be_bytes(), &little, usize::MAX).is_empty());
        let big = patterns(true);
        assert_eq!(scan(&delta.to_be_bytes(), &big, usize::MAX).len(), 1);
        assert!(scan(&delta.to_le_bytes(), &big, usize::MAX).is_empty());
    }

    #[test]
    fn text_constants_are_found_as_ascii() {
        let patterns = patterns(false);
        let found = scan(b"xx expand 32-byte k yy", &patterns, usize::MAX);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 3);
        assert_eq!(found[0].pattern.algorithm, "ChaCha / Salsa20");
    }

    /// FNV-1a over a table as laid out in memory. The digests below were
    /// computed by implementations written separately (Python: big-integer
    /// roots of primes, zlib, a log/antilog AES S-box).
    fn fnv1a(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    #[test]
    fn every_table_in_the_shipped_list_matches_its_digest() {
        // Read from `patterns`, the list `search` really uses, not from the
        // generators: a wrong polynomial typed into that list passes a test
        // that calls the generator directly.
        let patterns = patterns(false);
        let expected: [(&str, &str, Encoding, u64); 10] = [
            (
                "AES",
                "forward S-box",
                Encoding::Bytes,
                0xe6e1_048e_f0bc_324d,
            ),
            (
                "AES",
                "inverse S-box",
                Encoding::Bytes,
                0x88d1_6589_b07d_3b39,
            ),
            (
                "AES",
                "encryption T-table",
                Encoding::Le32,
                0x9ca3_a536_8014_62b5,
            ),
            (
                "AES",
                "decryption T-table",
                Encoding::Le32,
                0x1de7_fbec_4868_5cf9,
            ),
            (
                "CRC-32",
                "table, reflected",
                Encoding::Le32,
                0x3060_3b4e_fa40_d505,
            ),
            (
                "CRC-32",
                "table, MSB first",
                Encoding::Le32,
                0xa136_b0a9_79c2_b9a5,
            ),
            (
                "CRC-32C",
                "table, reflected",
                Encoding::Le32,
                0xc714_604d_6225_2085,
            ),
            (
                "SHA-256",
                "round constants",
                Encoding::Le32,
                0x5e2b_dd62_6424_f8c3,
            ),
            (
                "SHA-256",
                "initial state",
                Encoding::Le32,
                0xc9d1_f44c_aea8_59af,
            ),
            ("MD5", "sine table", Encoding::Le32, 0x08a8_e8aa_a0b0_ec79),
        ];
        for (algorithm, constant, encoding, digest) in expected {
            let pattern = find(&patterns, algorithm, constant, encoding);
            assert_eq!(fnv1a(&pattern.bytes), digest, "{algorithm}: {constant}");
        }
    }

    #[test]
    fn the_md5_table_is_all_64_constants_of_rfc_1321() {
        // RFC 1321 section 3.4 (the text prints two of them without their
        // leading zero). Pinned in full so that a libm that rounds `sin`
        // differently fails here.
        let rfc: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        assert_eq!(md5_t(), rfc);
    }

    /// The covering rule written the obvious way, as a reference.
    fn quadratic_scan<'a>(window: &[u8], patterns: &'a [Pattern]) -> Vec<(usize, &'a str)> {
        let mut found = Vec::new();
        for offset in 0..window.len() {
            for pattern in patterns {
                if window[offset..].starts_with(&pattern.bytes) {
                    found.push((offset, pattern));
                }
            }
        }
        let mut kept: Vec<(usize, &str)> = found
            .iter()
            .filter(|(offset, inner)| {
                !found.iter().any(|(other, outer)| {
                    outer.bytes.len() > inner.bytes.len()
                        && other <= offset
                        && offset + inner.bytes.len() <= other + outer.bytes.len()
                })
            })
            .map(|(offset, pattern)| (*offset, pattern.constant))
            .collect();
        kept.sort();
        kept
    }

    #[test]
    fn the_one_pass_scan_agrees_with_the_obvious_one_on_overlapping_windows() {
        let patterns = patterns(false);
        // Windows built from whole constants, from parts of them and from
        // noise, so that findings nest, overlap and sit side by side.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..120 {
            let mut window = Vec::new();
            for _ in 0..(next() % 14) {
                let pattern = &patterns[(next() % patterns.len() as u64) as usize];
                let bytes = &pattern.bytes;
                match next() % 4 {
                    0 => window.extend_from_slice(bytes),
                    1 => window.extend_from_slice(&bytes[..bytes.len() / 2]),
                    2 => window.extend_from_slice(&bytes[bytes.len() / 3..]),
                    _ => window.extend((0..(next() % 9)).map(|_| next() as u8)),
                }
            }
            let all = scan(&window, &patterns, usize::MAX);
            let mut fast: Vec<(usize, &str)> =
                all.iter().map(|f| (f.offset, f.pattern.constant)).collect();
            fast.sort();
            assert_eq!(fast, quadratic_scan(&window, &patterns), "{window:02x?}");
            // A limit returns the first findings of the unlimited scan.
            for limit in [0, 1, 2, 5] {
                let capped = scan(&window, &patterns, limit);
                assert_eq!(capped.len(), all.len().min(limit));
                for (a, b) in capped.iter().zip(&all) {
                    assert_eq!((a.offset, a.pattern), (b.offset, b.pattern));
                }
            }
        }
    }

    #[test]
    fn a_limit_stops_the_scan_instead_of_finishing_it() {
        // 64 MiB of one constant: finishing the pass collects sixteen million
        // findings and takes over a second here. With a limit the scan stops
        // after the tenth, in microseconds.
        let patterns = patterns(false);
        let word = 0x9E37_79B9u32.to_le_bytes();
        let window: Vec<u8> = word.iter().copied().cycle().take(64 << 20).collect();
        let started = std::time::Instant::now();
        let capped = scan(&window, &patterns, 10);
        assert_eq!(capped.len(), 10);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(300),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn random_looking_bytes_find_nothing() {
        // A deterministic xorshift stream: enough bytes that a 4-byte
        // constant has a real chance to appear if the scan were sloppy.
        let mut state = 0x1234_5678_9abc_def0u64;
        let image: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        assert!(scan(&image, &patterns(false), usize::MAX).is_empty());
    }

    #[test]
    fn every_pattern_is_distinct_and_named() {
        for big_endian in [false, true] {
            let patterns = patterns(big_endian);
            for (i, a) in patterns.iter().enumerate() {
                assert!(a.bytes.len() >= 4, "{}", a.label());
                for b in &patterns[i + 1..] {
                    assert!(
                        a.bytes != b.bytes,
                        "{} and {} are the same bytes",
                        a.label(),
                        b.label()
                    );
                }
            }
        }
    }
}
