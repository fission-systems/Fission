//! Natural logarithm as fdlibm's `__ieee754_log` computes it.
//!
//! The decision-tree builder ranks candidate fields by entropy, and some
//! candidates tie mathematically while summing the same terms in a different
//! order. Which one wins then depends on the last bit of `log`, and the host
//! `libm` is not the same everywhere: macOS rounds `ln(5/13)` one ulp away from
//! fdlibm. The checked-in `.sla` files were built by Ghidra's Java compiler,
//! whose `Math.log` and `StrictMath.log` agree with fdlibm on those inputs, so
//! the compiler computes `log` here, in plain IEEE double arithmetic, instead
//! of calling the platform. That also makes the output independent of the host.
//!
//! Transcribed from fdlibm 5.3 `e_log.c`:
//!
//! > Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
//! >
//! > Developed at SunSoft, a Sun Microsystems, Inc. business.
//! > Permission to use, copy, modify, and distribute this
//! > software is freely granted, provided that this notice
//! > is preserved.

const LN2_HI: f64 = 6.931_471_803_691_238_164_90e-01; // 3fe62e42 fee00000
const LN2_LO: f64 = 1.908_214_929_270_587_700_02e-10; // 3dea39ef 35793c76
const TWO54: f64 = 1.801_439_850_948_198_400_00e+16; // 43500000 00000000
const LG1: f64 = 6.666_666_666_666_735_130e-01; // 3FE55555 55555593
const LG2: f64 = 3.999_999_999_940_941_908e-01; // 3FD99999 9997FA04
const LG3: f64 = 2.857_142_874_366_239_149e-01; // 3FD24924 94229359
const LG4: f64 = 2.222_219_843_214_978_396e-01; // 3FCC71C5 1D8E78AF
const LG5: f64 = 1.818_357_216_161_805_012e-01; // 3FC74664 96CB03DE
const LG6: f64 = 1.531_383_769_920_937_332e-01; // 3FC39A09 D078C69F
const LG7: f64 = 1.479_819_860_511_658_591e-01; // 3FC2F112 DF3E5244

fn high_word(x: f64) -> i32 {
    (x.to_bits() >> 32) as u32 as i32
}

fn low_word(x: f64) -> u32 {
    x.to_bits() as u32
}

fn with_high_word(x: f64, hi: i32) -> f64 {
    f64::from_bits((u64::from(hi as u32) << 32) | u64::from(low_word(x)))
}

/// `ln(x)`, bit for bit as fdlibm's `__ieee754_log`.
pub(crate) fn log(mut x: f64) -> f64 {
    let mut hx = high_word(x);
    let lx = low_word(x);
    let mut k: i32 = 0;
    if hx < 0x0010_0000 {
        // x < 2**-1022
        if ((hx & 0x7fff_ffff) as u32 | lx) == 0 {
            return f64::NEG_INFINITY; // log(+-0) = -inf
        }
        if hx < 0 {
            return f64::NAN; // log(-#) = NaN
        }
        k -= 54;
        x *= TWO54; // subnormal number, scale up x
        hx = high_word(x);
    }
    if hx >= 0x7ff0_0000 {
        return x + x;
    }
    k += (hx >> 20) - 1023;
    hx &= 0x000f_ffff;
    let i = (hx + 0x95f64) & 0x0010_0000;
    x = with_high_word(x, hx | (i ^ 0x3ff0_0000)); // normalize x or x/2
    k += i >> 20;
    let f = x - 1.0;
    if (0x000f_ffff & (2 + hx)) < 3 {
        // |f| < 2**-20
        if f == 0.0 {
            if k == 0 {
                return 0.0;
            }
            let dk = f64::from(k);
            return dk * LN2_HI + dk * LN2_LO;
        }
        let r = f * f * (0.5 - 0.333_333_333_333_333_33 * f);
        if k == 0 {
            return f - r;
        }
        let dk = f64::from(k);
        return dk * LN2_HI - ((r - dk * LN2_LO) - f);
    }
    let s = f / (2.0 + f);
    let dk = f64::from(k);
    let z = s * s;
    let mut i = hx - 0x6147a;
    let w = z * z;
    let j = 0x6b851 - hx;
    let t1 = w * (LG2 + w * (LG4 + w * LG6));
    let t2 = z * (LG1 + w * (LG3 + w * (LG5 + w * LG7)));
    i |= j;
    let r = t2 + t1;
    if i > 0 {
        let hfsq = 0.5 * f * f;
        if k == 0 {
            return f - (hfsq - s * (hfsq + r));
        }
        dk * LN2_HI - ((hfsq - (s * (hfsq + r) + dk * LN2_LO)) - f)
    } else {
        if k == 0 {
            return f - s * (f - r);
        }
        dk * LN2_HI - ((s * (f - r) - dk * LN2_LO) - f)
    }
}

#[cfg(test)]
mod tests {
    use super::log;

    /// Values Java's `StrictMath.log` returns (JDK 21), as raw bits. `5/13` is
    /// the input where macOS libm differs by one ulp.
    #[test]
    fn matches_java_strictmath() {
        for (x, bits) in [
            (1.0 / 13.0, 0xc004_8504_2b31_8c51u64),
            (5.0 / 13.0, 0xbfee_938c_bceb_16dc),
            (7.0 / 13.0, 0xbfe3_cf2b_5061_7c96),
            (2.0, 0x3fe6_2e42_fefa_39ef),
        ] {
            assert_eq!(log(x).to_bits(), bits, "log({x})");
        }
    }

    #[test]
    fn special_values() {
        assert_eq!(log(1.0), 0.0);
        assert_eq!(log(0.0), f64::NEG_INFINITY);
        assert!(log(-1.0).is_nan());
        assert_eq!(log(f64::INFINITY), f64::INFINITY);
        // Subnormal input: 2^-1024.
        assert_eq!(
            log(f64::MIN_POSITIVE / 4.0),
            -1024.0 * std::f64::consts::LN_2
        );
    }
}
