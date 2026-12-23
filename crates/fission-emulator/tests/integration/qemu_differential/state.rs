//! One state record, and the values that go into it.
//!
//! ```text
//!   0  four integer inputs      128  four integer results
//!  32  three FP inputs          160  three FP results
//!  56  (unused)                 184  two flag words
//!  64  64 bytes of memory       200  (unused, to 256)
//! 256  input vectors            256  the same after the case
//! ```
//!
//! The vectors are only there where `Isa::record` is more than 256.

use super::isa::{Isa, Single};
use super::rng::Rng;

/// Where the vectors of a longer record start.
const VECTORS: usize = 256;
pub const MEMORY: std::ops::Range<usize> = 64..128;

/// What a case file says about a case's inputs.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Options {
    /// FP inputs and results are single precision.
    pub single: bool,
    /// Integer inputs are sign-extended words (MIPS64 word instructions are
    /// UNPREDICTABLE otherwise).
    pub word: bool,
    /// The second integer input is a divisor: not zero, and not -1, in its
    /// low word or whole (division by zero and MIN / -1 are undefined).
    pub divisor: bool,
    /// FP inputs are finite and within +-2^30: the conversion is in range.
    pub in_range: bool,
    /// The integer inputs hold floats (an ISA without FP registers): with
    /// `single`, one in each word.
    pub float_in_integer: bool,
    /// The operands are vectors, which `Isa::vectors` moves between the
    /// record's memory and the registers: lanes of every width have boundary
    /// values, or floats with `single` or `double`.
    pub vector: bool,
    /// The lanes of a `vector` case are doubles.
    pub double: bool,
}

const INTEGERS: &[u64] = &[
    0,
    1,
    2,
    7,
    31,
    32,
    33,
    63,
    64,
    65,
    0x7f,
    0x80,
    0xffff,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0xffff_ffff_8000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0x1122_3344_5566_7788,
    0x8122_f344_d566_7788,
    // Signaling NaNs, as two singles.
    0x7fa0_0001_ffa0_0001,
];

const DOUBLES: &[f64] = &[
    0.0,
    -0.0,
    0.5,
    -0.5,
    1.0,
    -1.0,
    1.5,
    -1.5,
    2.5,
    -2.5,
    3.0,
    1e-3,
    2_147_483_647.5,
    2_147_483_648.0,
    -2_147_483_649.0,
    4_294_967_295.0,
    4_294_967_296.0,
    9.223_372_036_854_775e18,
    9.223_372_036_854_776e18,
    -9.223_372_036_854_776e18,
    1.844_674_407_370_955_2e19,
    1e30,
    -1e30,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
];

fn integer(rng: &mut Rng, options: Options) -> u64 {
    let value = if rng.chance(60) {
        rng.pick(INTEGERS)
    } else {
        rng.next_u64() >> rng.below(64)
    };
    if options.word {
        value as u32 as i32 as i64 as u64
    } else {
        value
    }
}

fn double(rng: &mut Rng, options: Options) -> f64 {
    let small = (rng.next_u64() as i64 >> 33) as f64 / 64.0;
    let value = if rng.chance(70) {
        rng.pick(DOUBLES)
    } else {
        small
    };
    // A NaN is in no range.
    let in_range = value.abs() <= f64::from(1 << 30);
    if options.in_range && !in_range {
        small / 4.0
    } else {
        value
    }
}

fn float_image(isa: &Isa, options: Options, value: f64) -> u64 {
    if !options.single {
        return value.to_bits();
    }
    let single = value as f32;
    let word = u64::from(single.to_bits());
    match isa.single {
        Single::Boxed => 0xffff_ffff_0000_0000 | word,
        Single::Low => word,
        Single::High => word << 32,
        Single::AsDouble => f64::from(single).to_bits(),
    }
}

fn is_undefined_divisor(value: u64) -> bool {
    matches!(value as u32, 0 | u32::MAX)
}

fn integer_inputs(rng: &mut Rng, options: Options) -> [u64; 4] {
    let mut values = std::array::from_fn(|_| integer(rng, options));
    if options.divisor && is_undefined_divisor(values[1]) {
        values[1] = 3;
    }
    values
}

fn float_inputs(isa: &Isa, rng: &mut Rng, options: Options) -> [u64; 3] {
    let mut values: [f64; 3] = std::array::from_fn(|_| double(rng, options));
    // The cases about zeros of both signs, equal magnitudes and x - x.
    if rng.chance(12) {
        values[1] = -values[0];
    }
    values.map(|value| float_image(isa, options, value))
}

fn float_words(rng: &mut Rng, options: Options) -> [u64; 4] {
    let mut values: [f64; 4] = std::array::from_fn(|_| double(rng, options));
    if rng.chance(12) {
        values[1] = -values[0];
    }
    values.map(|value| match options.single {
        true => {
            let high = double(rng, options) as f32;
            u64::from(high.to_bits()) << 32 | u64::from((value as f32).to_bits())
        }
        false => value.to_bits(),
    })
}

fn vector_memory(rng: &mut Rng, options: Options) -> [u64; 8] {
    if options.single || options.double {
        let (low, high) = (float_words(rng, options), float_words(rng, options));
        return std::array::from_fn(|i| if i < 4 { low[i] } else { high[i - 4] });
    }
    const BYTES: &[u64] = &[0, 1, 7, 8, 0x0f, 0x1f, 0x7f, 0x80, 0xff, 0xfe];
    let mut words = std::array::from_fn(|_| match rng.below(3) {
        0 => integer(rng, options),
        1 => (0..8).fold(0, |word, _| word << 8 | rng.pick(BYTES)),
        _ => rng.next_u64(),
    });
    // Equal operands, whole and in part.
    if rng.chance(12) {
        words[2] = words[0];
        words[3] = words[1] ^ rng.pick(BYTES);
    }
    words
}

/// The input half of a record; the result half starts as a pattern no
/// instruction leaves by accident.
pub fn record(isa: &Isa, options: Options, rng: &mut Rng) -> Vec<u8> {
    let mut out = vec![0xa5; isa.record];
    let mut put = |at: usize, values: &[u64]| {
        for (slot, value) in out[at..].chunks_exact_mut(8).zip(values) {
            slot.copy_from_slice(&value.to_be_bytes());
            if !isa.big_endian {
                slot.reverse();
            }
        }
    };
    if options.float_in_integer {
        put(0, &float_words(rng, options));
    } else {
        put(0, &integer_inputs(rng, options));
    }
    put(32, &float_inputs(isa, rng, options));
    // Memory holds the same kinds of values, not noise, so that a load of a
    // boundary value happens.
    let memory: [u64; 8] = match options.vector {
        true => vector_memory(rng, options),
        false => std::array::from_fn(|_| integer(rng, Options::default())),
    };
    put(MEMORY.start, &memory);
    for at in (VECTORS..isa.record).step_by(64) {
        put(at, &vector_memory(rng, options));
    }
    out
}

fn word_at(isa: &Isa, record: &[u8], at: usize) -> u64 {
    let bytes: [u8; 8] = record[at..at + 8].try_into().unwrap();
    if isa.big_endian {
        u64::from_be_bytes(bytes)
    } else {
        u64::from_le_bytes(bytes)
    }
}

/// `value`'s defined bits, and whether they are a NaN.
fn float_result(isa: &Isa, options: Options, value: u64) -> (u64, bool) {
    let single_nan = |w: u64| f32::from_bits(w as u32).is_nan();
    let double_nan = f64::from_bits(value).is_nan();
    if !options.single {
        return (value, double_nan);
    }
    match isa.single {
        Single::Boxed => (value, value >> 32 == 0xffff_ffff && single_nan(value)),
        Single::Low => (value & 0xffff_ffff, single_nan(value)),
        Single::High => (value, single_nan(value >> 32)),
        Single::AsDouble => (value, double_nan),
    }
}

/// A field in which two finished records differ, with QEMU's and Fission's
/// value.
pub type Difference = (String, u64, u64);

fn compare_word(name: &str, qemu: u64, fission: u64) -> Option<Difference> {
    (qemu != fission).then(|| (name.to_string(), qemu, fission))
}

/// Two floats as `float_result` gives them. Two NaNs with different payloads
/// are `<field>~nan`.
fn compare_float(name: &str, qemu: (u64, bool), fission: (u64, bool)) -> Option<Difference> {
    let tag = if qemu.1 && fission.1 { "~nan" } else { "" };
    compare_word(&format!("{name}{tag}"), qemu.0, fission.0)
}

/// The result fields in which two finished records differ.
pub fn differences(isa: &Isa, options: Options, qemu: &[u8], fission: &[u8]) -> Vec<Difference> {
    let at = |offset: usize| (word_at(isa, qemu, offset), word_at(isa, fission, offset));
    let word = |(name, offset): (&str, usize)| {
        let (q, f) = at(offset);
        compare_word(name, q, f)
    };
    let float = |(name, offset): (&str, usize)| {
        let (q, f) = at(offset);
        compare_float(
            name,
            float_result(isa, options, q),
            float_result(isa, options, f),
        )
    };
    let integers = ["r0", "r1", "r2", "r3"].into_iter().zip((128..).step_by(8));
    let floats = ["f0", "f1", "f2"].into_iter().zip((160..).step_by(8));
    let flags = ["flags", "flags2"].into_iter().zip((184..).step_by(8));
    let memory = MEMORY.step_by(8).map(|offset| ("mem", offset));
    let vectors = (VECTORS..isa.record).step_by(8).map(|offset| ("v", offset));
    integers
        .filter_map(word)
        .chain(floats.filter_map(float))
        .chain(flags.chain(memory).chain(vectors).filter_map(word))
        .collect()
}

/// The inputs of a record, for a reproducer line.
pub fn describe(isa: &Isa, record: &[u8]) -> String {
    let words = |r: std::ops::Range<usize>| {
        r.step_by(8)
            .map(|at| format!("{:#x}", word_at(isa, record, at)))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "r={} f={} mem={}",
        words(0..32),
        words(32..56),
        words(MEMORY)
    )
}
