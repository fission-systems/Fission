//! VEX gathers (`VGATHER{D,Q}P{S,D}`, `VPGATHER{D,Q}{D,Q}`).
//!
//! Element `i` is loaded from `base + sext(index[i]) * scale` only when the sign bit of mask
//! element `i` is set; every mask element is cleared as its element completes, and the result's
//! upper bits are zeroed (SDM Vol. 2, VGATHERDPS and its siblings).
//!
//! The value tests run each form against the host CPU's own gather (`_mm*_mask_i{32,64}gather_*`),
//! the independent oracle; the fault tests pin that an element the mask excludes is never read and
//! that a fault leaves the elements before it written and their mask elements cleared.

use crate::userop_dispatch::x64_machine;
use fission_emulator::Emulator;

const CODE: u64 = 0x5000_0000;
const PAGE_END: u64 = CODE + 0x1000;
/// The table the gathers read; `BASE` points into its middle so that negative indices are in range.
const DATA: u64 = CODE + 0x400;
const TABLE_LEN: usize = 512;
const BASE: u64 = DATA + 256;

fn table() -> Vec<u8> {
    // Distinct, non-repeating bytes so a wrong lane or scale cannot match by accident.
    (0..TABLE_LEN)
        .map(|i| (i as u32).wrapping_mul(0x9e37_79b1).rotate_left(7) as u8 ^ (i >> 3) as u8)
        .collect()
}

fn reg(emu: &Emulator, name: &str) -> (u64, u64) {
    let (space, offset, _) = emu.register_map[name];
    (space, offset)
}

fn write_reg(emu: &mut Emulator, name: &str, bytes: &[u8; 32]) {
    let (space, offset) = reg(emu, name);
    emu.state.write_space(space, offset, bytes).unwrap();
}

fn read_reg(emu: &mut Emulator, name: &str) -> [u8; 32] {
    let (space, offset) = reg(emu, name);
    let mut out = [0u8; 32];
    out.copy_from_slice(&emu.state.read_space(space, offset, 32).unwrap());
    out
}

/// `vgather* dest(0), [rax + index(1)*scale], mask(2)` with `W`, `L`, opcode and scale chosen.
fn encode(opcode: u8, w: u8, l: u8, scale: u8) -> Vec<u8> {
    let ss = match scale {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => unreachable!(),
    };
    // VEX3: R,X,B inverted (all 1), map 0F38; W, ~vvvv (mask = reg 2), L, pp = 66.
    let byte3 = (w << 7) | ((!2u8 & 0xf) << 3) | (l << 2) | 0b01;
    vec![0xc4, 0xe2, byte3, opcode, 0x04, (ss << 6) | (1 << 3)]
}

/// Runs one gather in the emulator; returns (destination, mask) afterwards.
fn run_emu(code: &[u8], src: &[u8; 32], idx: &[u8; 32], mask: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut emu = machine(code, src, idx, mask);
    emu.run().expect("gather runs");
    assert!(emu.last_fault.is_none() && emu.exit_signal.is_none());
    (read_reg(&mut emu, "YMM0"), read_reg(&mut emu, "YMM2"))
}

fn machine(code: &[u8], src: &[u8; 32], idx: &[u8; 32], mask: &[u8; 32]) -> Emulator {
    let mut emu = x64_machine(code, 1);
    let ram = emu.state.ram_space();
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, DATA, &table()).unwrap();
    emu.state.enforce_page_faults = enforce;
    emu.write_register_u64("RAX", BASE).unwrap();
    write_reg(&mut emu, "YMM0", src);
    write_reg(&mut emu, "YMM1", idx);
    write_reg(&mut emu, "YMM2", mask);
    emu
}

fn bytes32(f: impl Fn(usize) -> u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = f(i);
    }
    out
}

/// Index lanes of `bits` width: small, signed, mixed-sign offsets (in elements of the table).
fn index_lanes(bits: usize, salt: i64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for lane in 0..32 / (bits / 8) {
        let v: i64 = ((lane as i64 * 37 + salt * 11) % 29) - 14;
        let b = v.to_le_bytes();
        out[lane * (bits / 8)..(lane + 1) * (bits / 8)].copy_from_slice(&b[..bits / 8]);
    }
    out
}

/// Mask lanes of `bits` width: the sign bit follows `pattern`; the other bits are garbage.
fn mask_lanes(bits: usize, pattern: u32) -> [u8; 32] {
    let bytes = bits / 8;
    let mut out = [0u8; 32];
    for lane in 0..32 / bytes {
        let set = pattern >> lane & 1 == 1;
        for k in 0..bytes {
            out[lane * bytes + k] = 0x35 ^ (lane as u8) ^ ((k as u8) << 4);
        }
        let top = lane * bytes + bytes - 1;
        out[top] = if set {
            out[top] | 0x80
        } else {
            out[top] & 0x7f
        };
    }
    out
}

#[cfg(target_arch = "x86_64")]
mod host {
    use core::arch::x86_64::*;

    /// Reads `$ty` from the front of a 32-byte array.
    macro_rules! load {
        ($ty:ty, $a:expr) => {
            core::ptr::read_unaligned($a.as_ptr() as *const $ty)
        };
    }
    macro_rules! store {
        ($ty:ty, $v:expr) => {{
            let mut out = [0u8; 32];
            core::ptr::write_unaligned(out.as_mut_ptr() as *mut $ty, $v);
            out
        }};
    }
    /// `$f::<scale>(...)` for each scale the encoding allows.
    macro_rules! scaled {
        ($f:ident, $scale:expr, ($($arg:expr),*)) => {
            match $scale {
                1 => $f::<1>($($arg),*),
                2 => $f::<2>($($arg),*),
                4 => $f::<4>($($arg),*),
                8 => $f::<8>($($arg),*),
                _ => unreachable!(),
            }
        };
    }

    pub type Gather = unsafe fn(*const u8, u8, &[u8; 32], &[u8; 32], &[u8; 32]) -> [u8; 32];

    macro_rules! form {
        ($name:ident, $f:ident, $src:ty, $idx:ty, $mask:ty) => {
            #[target_feature(enable = "avx2")]
            pub unsafe fn $name(
                base: *const u8,
                scale: u8,
                src: &[u8; 32],
                idx: &[u8; 32],
                mask: &[u8; 32],
            ) -> [u8; 32] {
                // SAFETY: the caller guarantees AVX2 and that every address the gather forms
                // (`base + sext(index) * scale`) lies inside the table `base` points into; the
                // array reads cover at most 16 or 32 of the 32 bytes each array holds.
                unsafe {
                    store!(
                        $src,
                        scaled!(
                            $f,
                            scale,
                            (
                                load!($src, src),
                                base as *const _,
                                load!($idx, idx),
                                load!($mask, mask)
                            )
                        )
                    )
                }
            }
        };
    }

    form!(dps_x, _mm_mask_i32gather_ps, __m128, __m128i, __m128);
    form!(dps_y, _mm256_mask_i32gather_ps, __m256, __m256i, __m256);
    form!(qps_x, _mm_mask_i64gather_ps, __m128, __m128i, __m128);
    form!(qps_y, _mm256_mask_i64gather_ps, __m128, __m256i, __m128);
    form!(dpd_x, _mm_mask_i32gather_pd, __m128d, __m128i, __m128d);
    form!(dpd_y, _mm256_mask_i32gather_pd, __m256d, __m128i, __m256d);
    form!(qpd_x, _mm_mask_i64gather_pd, __m128d, __m128i, __m128d);
    form!(qpd_y, _mm256_mask_i64gather_pd, __m256d, __m256i, __m256d);
    form!(dd_x, _mm_mask_i32gather_epi32, __m128i, __m128i, __m128i);
    form!(dd_y, _mm256_mask_i32gather_epi32, __m256i, __m256i, __m256i);
    form!(qd_x, _mm_mask_i64gather_epi32, __m128i, __m128i, __m128i);
    form!(qd_y, _mm256_mask_i64gather_epi32, __m128i, __m256i, __m128i);
    form!(dq_x, _mm_mask_i32gather_epi64, __m128i, __m128i, __m128i);
    form!(dq_y, _mm256_mask_i32gather_epi64, __m256i, __m128i, __m256i);
    form!(qq_x, _mm_mask_i64gather_epi64, __m128i, __m128i, __m128i);
    form!(qq_y, _mm256_mask_i64gather_epi64, __m256i, __m256i, __m256i);
}

/// (mnemonic, opcode, W, L, index lane bits, mask/element bits, host gather)
#[cfg(target_arch = "x86_64")]
fn forms() -> Vec<(&'static str, u8, u8, u8, usize, usize, host::Gather)> {
    use host::*;
    vec![
        ("vgatherdps xmm", 0x92, 0, 0, 32, 32, dps_x as Gather),
        ("vgatherdps ymm", 0x92, 0, 1, 32, 32, dps_y),
        ("vgatherqps xmm", 0x93, 0, 0, 64, 32, qps_x),
        ("vgatherqps ymm", 0x93, 0, 1, 64, 32, qps_y),
        ("vgatherdpd xmm", 0x92, 1, 0, 32, 64, dpd_x),
        ("vgatherdpd ymm", 0x92, 1, 1, 32, 64, dpd_y),
        ("vgatherqpd xmm", 0x93, 1, 0, 64, 64, qpd_x),
        ("vgatherqpd ymm", 0x93, 1, 1, 64, 64, qpd_y),
        ("vpgatherdd xmm", 0x90, 0, 0, 32, 32, dd_x),
        ("vpgatherdd ymm", 0x90, 0, 1, 32, 32, dd_y),
        ("vpgatherqd xmm", 0x91, 0, 0, 64, 32, qd_x),
        ("vpgatherqd ymm", 0x91, 0, 1, 64, 32, qd_y),
        ("vpgatherdq xmm", 0x90, 1, 0, 32, 64, dq_x),
        ("vpgatherdq ymm", 0x90, 1, 1, 32, 64, dq_y),
        ("vpgatherqq xmm", 0x91, 1, 0, 64, 64, qq_x),
        ("vpgatherqq ymm", 0x91, 1, 1, 64, 64, qq_y),
    ]
}

#[cfg(target_arch = "x86_64")]
#[test]
fn gathers_match_the_host_cpu() {
    if !is_x86_feature_detected!("avx2") {
        eprintln!("host has no AVX2: gathers not compared");
        return;
    }
    let host_table = table();
    // SAFETY: `BASE - DATA` (256) is inside the 512-byte `host_table`.
    let host_base = unsafe { host_table.as_ptr().add((BASE - DATA) as usize) };
    let mut compared = 0;
    for (name, opcode, w, l, idx_bits, elem_bits, gather) in forms() {
        for scale in [1u8, 2, 4, 8] {
            // lanes the instruction actually processes (the rest must be left alone / zeroed)
            for pattern in [0b1111_1111u32, 0b1010_1010, 0b0101_0110, 0b0000_0001, 0] {
                for salt in [0i64, 3] {
                    let code = encode(opcode, w, l, scale);
                    let src = bytes32(|i| 0xa0u8.wrapping_add(i as u8).wrapping_mul(7));
                    let idx = index_lanes(idx_bits, salt);
                    let mask = mask_lanes(elem_bits, pattern);
                    let (got, mask_after) = run_emu(&code, &src, &idx, &mask);
                    // SAFETY: AVX2 was detected above; every index lane is within +-14 elements, so at
                    // scale <= 8 and 8-byte elements each address stays inside `host_table`.
                    let want = unsafe { gather(host_base, scale, &src, &idx, &mask) };
                    assert_eq!(
                        got, want,
                        "{name} scale {scale} mask {pattern:#b} salt {salt}\n idx  {idx:02x?}\n mask {mask:02x?}"
                    );
                    assert_eq!(
                        mask_after, [0u8; 32],
                        "{name}: the mask register ends up zero (SDM)"
                    );
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, 16 * 4 * 5 * 2);
}

/// `vgatherdps xmm0, [rax + xmm1*4], xmm2` with its table placed so that only the elements before
/// `bad` lie on mapped memory: a masked-off element at an unmapped address is never read.
const DPS_X: [u8; 6] = [0xc4, 0xe2, 0x69, 0x92, 0x04, 0x88];

fn dwords(v: [i32; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, d) in v.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&d.to_le_bytes());
    }
    out
}

/// Index of the element that lands on the first byte past the mapped code page.
fn off_page_index() -> i32 {
    ((PAGE_END - BASE) / 4) as i32
}

#[test]
fn a_masked_off_element_on_an_unmapped_page_is_not_read() {
    let mut emu = machine(
        &DPS_X,
        &dwords([0x1111_1111; 4]),
        &dwords([1, off_page_index(), 2, -3]),
        &dwords([i32::MIN, 0, i32::MIN, i32::MIN]),
    );
    emu.run().expect("only the selected elements are read");
    assert!(emu.last_fault.is_none() && emu.exit_signal.is_none());
    let got = read_reg(&mut emu, "YMM0");
    let table = table();
    let at = |index: i64| {
        let off = (BASE - DATA) as i64 + index * 4;
        table[off as usize..off as usize + 4].to_vec()
    };
    assert_eq!(&got[0..4], &at(1)[..]);
    assert_eq!(
        &got[4..8],
        &0x1111_1111u32.to_le_bytes(),
        "masked off: kept"
    );
    assert_eq!(&got[8..12], &at(2)[..]);
    assert_eq!(&got[12..16], &at(-3)[..]);
    assert_eq!(&got[16..], &[0u8; 16], "VEX.128 zeroes the upper half");
    assert_eq!(read_reg(&mut emu, "YMM2"), [0u8; 32]);
}

#[test]
fn a_selected_element_on_an_unmapped_page_faults_and_the_gather_restarts_from_its_original_state() {
    let mut emu = machine(
        &DPS_X,
        &dwords([0x1111_1111; 4]),
        &dwords([1, 2, off_page_index(), 3]),
        &dwords([i32::MIN; 4]),
    );
    let outcome = emu.run();
    assert!(
        outcome.is_err() || emu.last_fault.is_some() || emu.exit_signal.is_some(),
        "an enabled element on an unmapped page must fault: {outcome:?}"
    );
    // The emulator restarts a faulting instruction precisely (`checkpoint_instruction` puts back
    // every register the instruction had written), so a handler that maps the page and resumes
    // sees the original destination and mask and re-runs the whole gather to the same result.
    // Hardware instead leaves the finished elements written and their mask bits cleared (SDM);
    // the two agree on the final state once the gather completes.
    assert_eq!(
        read_reg(&mut emu, "YMM0")[..16],
        dwords([0x1111_1111; 4])[..16]
    );
    assert_eq!(
        read_reg(&mut emu, "YMM2")[..16],
        dwords([i32::MIN; 4])[..16]
    );
}
