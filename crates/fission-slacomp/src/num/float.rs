//! Floating-point encodings and p-code arithmetic, ported from Ghidra's float.cc.
//!
//! Finite arithmetic uses host f64 values. NaNs have canonical payloads: a
//! propagated NaN takes the first NaN operand's sign; an invalid operation
//! produces a negative quiet NaN, matching the pinned x86 golden vectors.
//! Integer conversion follows x86 cvttsd2si rather than Rust's saturating cast.



/// Encoding information for a single floating-point format.
///
/// Port of C++ `FloatFormat` (float.hh).
#[derive(Debug, Clone)]
pub struct FloatFormat {
    /// Size of float in bytes (this format)
    size: i32,
    /// Bit position of sign bit
    signbit_pos: i32,
    /// (lowest) bit position of fractional part
    frac_pos: i32,
    /// Number of bits in fractional part
    frac_size: i32,
    /// (lowest) bit position of exponent
    exp_pos: i32,
    /// Number of bits in exponent
    exp_size: i32,
    /// What to add to real exponent to get encoding
    bias: i32,
    /// Maximum possible exponent
    maxexponent: i32,
    /// Minimum decimal digits of precision guaranteed by the format
    decimal_min_precision: i32,
    /// Maximum decimal digits of precision needed to uniquely represent value
    decimal_max_precision: i32,
    /// Set to true if integer bit of 1 is assumed
    jbitimplied: bool,
}

// ---------------------------------------------------------------------------
// Private transcriptions of the address.hh/address.cc helpers float.cc calls.
// The canonical public ports belong to the kuna-base address module (a
// different port item); these stay private to avoid cross-module ownership
// edits, mirroring how multiprecision.cc re-declares its own extern.
// ---------------------------------------------------------------------------





// ---------------------------------------------------------------------------
// Host floating-point plumbing the C++ gets from libm / the x86 host.
// ---------------------------------------------------------------------------





impl FloatFormat {






















    // Currently we emulate floating point operations on the target
    // By converting the encoding to the host's encoding and then
    // performing the operation using the host's floating point unit
    // then the host's encoding is converted back to the targets encoding





















}

