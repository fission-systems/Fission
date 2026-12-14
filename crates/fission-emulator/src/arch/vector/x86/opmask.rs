//! EVEX integer comparisons return one predicate bit per lane, not a
//! full-width vector. SLEIGH applies the writemask and zeros inactive bits
//! in KReg_reg after the userop; this module computes only the raw mask.
//! Masked-memory fault suppression is not modeled here.

use super::{read_elem_u64, sign_extend_esize};

const SUPPORTED: &[&str] = &[
    "vpcmpb_avx512bw",
    "vpcmpb_avx512vl",
    "vpcmpd_avx512f",
    "vpcmpd_avx512vl",
    "vpcmpeqb_avx512bw",
    "vpcmpeqb_avx512vl",
    "vpcmpeqd_avx512f",
    "vpcmpeqd_avx512vl",
    "vpcmpeqq_avx512f",
    "vpcmpeqq_avx512vl",
    "vpcmpeqw_avx512bw",
    "vpcmpeqw_avx512vl",
    "vpcmpgtb_avx512bw",
    "vpcmpgtb_avx512vl",
    "vpcmpgtd_avx512f",
    "vpcmpgtd_avx512vl",
    "vpcmpgtq_avx512f",
    "vpcmpgtq_avx512vl",
    "vpcmpgtw_avx512bw",
    "vpcmpgtw_avx512vl",
    "vpcmpq_avx512f",
    "vpcmpq_avx512vl",
    "vpcmpub_avx512bw",
    "vpcmpub_avx512vl",
    "vpcmpud_avx512f",
    "vpcmpud_avx512vl",
    "vpcmpuq_avx512f",
    "vpcmpuq_avx512vl",
    "vpcmpuw_avx512bw",
    "vpcmpuw_avx512vl",
    "vpcmpw_avx512bw",
    "vpcmpw_avx512vl",
];

#[derive(Clone, Copy)]
pub(super) enum Predicate {
    Equal,
    SignedGreater,
    Immediate { signed: bool },
}

pub(super) fn descriptor(name: &str) -> Option<(&'static str, &'static [usize], usize, Predicate)> {
    let name = SUPPORTED[SUPPORTED.binary_search(&name).ok()?];
    let (base, family) = name.split_once('_')?;
    let widths: &[usize] = match family {
        "avx512vl" => &[16, 32],
        "avx512f" | "avx512bw" => &[64],
        _ => return None,
    };
    let lane_bytes = match base.as_bytes().last()? {
        b'b' => 1,
        b'w' => 2,
        b'd' => 4,
        b'q' => 8,
        _ => return None,
    };
    let predicate = if base.starts_with("vpcmpeq") {
        Predicate::Equal
    } else if base.starts_with("vpcmpgt") {
        Predicate::SignedGreater
    } else {
        Predicate::Immediate {
            signed: !base.starts_with("vpcmpu"),
        }
    };
    Some((name, widths, lane_bytes, predicate))
}

pub(super) fn evaluate(name: &str, a: &[u8], b: &[u8], imm: Option<u8>) -> Option<u64> {
    let (_, widths, lane_bytes, pred) = descriptor(name)?;
    if !widths.contains(&a.len()) || a.len() != b.len() {
        return None;
    }
    let (signed, predicate) = match (pred, imm) {
        (Predicate::Equal, None) => (false, 0),
        (Predicate::SignedGreater, None) => (true, 6),
        (Predicate::Immediate { signed }, Some(imm)) => (signed, imm & 7),
        _ => return None,
    };
    let mut mask = 0u64;
    for i in 0..a.len() / lane_bytes {
        let a = read_elem_u64(a, i, lane_bytes);
        let b = read_elem_u64(b, i, lane_bytes);
        let order = if signed {
            sign_extend_esize(a, lane_bytes).cmp(&sign_extend_esize(b, lane_bytes))
        } else {
            a.cmp(&b)
        };
        let bit = match predicate {
            0 => order.is_eq(),
            1 => order.is_lt(),
            2 => order.is_le(),
            3 => false,
            4 => order.is_ne(),
            5 => order.is_ge(),
            6 => order.is_gt(),
            7 => true,
            _ => unreachable!("three-bit predicate"),
        };
        mask |= u64::from(bit) << i;
    }
    Some(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_shape_and_predicate_has_exact_lane_bits() {
        assert_eq!(SUPPORTED.len(), 32);
        for &name in SUPPORTED {
            let (_, widths, lane, pred) = descriptor(name).unwrap();
            for &width in widths {
                let count = width / lane;
                let mut a = vec![0; width];
                let mut b = vec![0; width];
                // Equal, negative-vs-positive, positive-vs-negative, repeat.
                for i in 0..count {
                    if i % 3 == 1 {
                        a[i * lane + lane - 1] = 0x80;
                        b[i * lane] = 1;
                    } else if i % 3 == 2 {
                        a[i * lane] = 1;
                        b[i * lane + lane - 1] = 0x80;
                    }
                }
                let immediate = matches!(pred, Predicate::Immediate { .. });
                for imm in 0..if immediate { 8 } else { 1 } {
                    let (signed, p) = match pred {
                        Predicate::Equal => (false, 0),
                        Predicate::SignedGreater => (true, 6),
                        Predicate::Immediate { signed } => (signed, imm),
                    };
                    let mut expected = 0;
                    for i in 0..count {
                        // Independent truth table, in equality/less/greater order.
                        let relation = match i % 3 {
                            0 => 0,
                            1 if signed => 1,
                            2 if !signed => 1,
                            _ => 2,
                        };
                        let truth = [0b001, 0b010, 0b011, 0, 0b110, 0b101, 0b100, 0b111];
                        if truth[p as usize] & (1 << relation) != 0 {
                            expected |= 1u64 << i;
                        }
                    }
                    assert_eq!(
                        evaluate(name, &a, &b, immediate.then_some(imm)),
                        Some(expected),
                        "{name} width={width} imm={imm}"
                    );
                    if immediate {
                        assert_eq!(evaluate(name, &a, &b, Some(imm | 0xf8)), Some(expected));
                    }
                }
            }
        }
    }

    #[test]
    fn checks_shape_and_operand_contract_and_bit_63() {
        let a = [0; 64];
        let mut b = [1; 64];
        b[63] = 0;
        assert_eq!(evaluate("vpcmpeqb_avx512bw", &a, &b, None), Some(1 << 63));
        assert_eq!(evaluate("vpcmpeqb_avx512vl", &a, &b, None), None);
        assert_eq!(evaluate("vpcmpeqb_avx512bw", &a, &b[..32], None), None);
        assert_eq!(evaluate("vpcmpeqb_avx512bw", &a, &b, Some(0)), None);
        assert_eq!(evaluate("vpcmpb_avx512bw", &a, &b, None), None);
        assert_eq!(evaluate("vpcmpb_avx512f", &a, &b, Some(0)), None);
    }
}
