//! Concrete RISC-V userop semantics.
//!
//! The SLEIGH spec settles the vector configuration (`vsetvli`, `vsetivli`,
//! `vsetvl`) through two userops, because the granted vector length depends on
//! the hart's VLEN and on a choice the architecture leaves to it:
//!
//! - `vsetvl(avl, vtype)`: the vector length granted, written to `vl` and `rd`;
//! - `vsetvl_vtype(vtype)`: the value `vtype` reads back.
//!
//! Reference: RISC-V "V" Vector Extension 1.0, sections 3.4 (`vtype`) and 6
//! (configuration-setting instructions). VLEN is the width of the spec's
//! vector registers and ELEN is 64. Where the manual leaves a choice, the
//! answer is what `qemu-riscv64` 8.2 gives: `vl = min(AVL, VLMAX)`, and a
//! fractional LMUL is supported while `VLMAX` is at least one.

use crate::core::Emulator;
use anyhow::{Result, bail};

/// The widest vector element, in bits.
const ELEN: u64 = 64;

/// VLMAX for `vtype` on a hart with `vlen` bits per vector register, or `None`
/// when the setting is unsupported, which sets `vill`.
fn vlmax(vtype: u64, vlen: u64) -> Option<u64> {
    // Bits 7:0 are `vma`, `vta`, `vsew` and `vlmul`; the rest are reserved, and
    // a requested `vill` (bit XLEN-1) is among them.
    if vtype >> 8 != 0 {
        return None;
    }
    let sew = 8u64 << ((vtype >> 3) & 7);
    if sew > ELEN {
        return None;
    }
    let lmul_in_eighths: u64 = match vtype & 7 {
        0 => 8,
        1 => 16,
        2 => 32,
        3 => 64,
        5 => 1,
        6 => 2,
        7 => 4,
        _ => return None,
    };
    let elements = vlen * lmul_in_eighths / (8 * sew);
    (elements != 0).then_some(elements)
}

/// Answer a vector configuration userop before OS dispatch.
///
/// Returns false for any other name or architecture; otherwise the data result
/// is left in `callother_result`.
pub(crate) fn answer_vector_configuration(
    emu: &mut Emulator,
    name: &str,
    input_vals: &[u64],
    output_size: u32,
) -> Result<bool> {
    if !emu.arch.name.starts_with("RISCV") || !matches!(name, "vsetvl" | "vsetvl_vtype") {
        return Ok(false);
    }
    let (_, _, register_bytes) = emu.register_location("v0")?;
    let vlen = u64::from(register_bytes) * 8;
    emu.callother_result = match (name, input_vals) {
        ("vsetvl", &[avl, vtype]) => vlmax(vtype, vlen).map_or(0, |max| max.min(avl)),
        ("vsetvl_vtype", &[vtype]) if matches!(output_size, 4 | 8) => {
            if vlmax(vtype, vlen).is_some() {
                vtype
            } else {
                1u64 << (output_size * 8 - 1)
            }
        }
        _ => bail!("{name}: unexpected operands"),
    };
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::vlmax;

    /// `vsew` in bits 5:3 and `vlmul` in bits 2:0.
    fn vtype(vsew: u64, vlmul: u64) -> u64 {
        (vsew << 3) | vlmul
    }

    #[test]
    fn vlmax_is_vlen_times_lmul_over_sew() {
        for (vlen, vsew, vlmul, expected) in [
            (256, 0, 0, 32), // e8, m1
            (256, 2, 0, 8),  // e32, m1
            (256, 1, 1, 32), // e16, m2
            (256, 3, 3, 32), // e64, m8
            (256, 0, 5, 4),  // e8, mf8
            (256, 2, 5, 1),  // e32, mf8
            (256, 3, 6, 1),  // e64, mf4
            (128, 2, 0, 4),  // a narrower hart
        ] {
            assert_eq!(
                vlmax(vtype(vsew, vlmul), vlen),
                Some(expected),
                "vlen={vlen} vsew={vsew} vlmul={vlmul}"
            );
        }
    }

    #[test]
    fn an_unsupported_vtype_has_no_vlmax() {
        for (case, value) in [
            ("no element fits e64, mf8", vtype(3, 5)),
            ("reserved vlmul", vtype(2, 4)),
            ("reserved vsew", vtype(4, 0)),
            ("reserved bit 8", 0x100),
            ("vill requested on RV64", 1 << 63),
            ("vill requested on RV32", 1 << 31),
        ] {
            assert_eq!(vlmax(value, 256), None, "{case}");
        }
    }
}
