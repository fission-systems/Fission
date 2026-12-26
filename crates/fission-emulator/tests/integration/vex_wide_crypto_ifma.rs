//! VEX.256 `VAESENC`/`VAESENCLAST`/`VAESDEC`/`VAESDECLAST` and `VPCLMULQDQ`,
//! and the VEX (AVX-IFMA) `VPMADD52LUQ`/`VPMADD52HUQ`, which had no
//! constructor, executed by the emulator. All of ZMM1 is compared, so the upper
//! half of the YMM result and the zeroing above it are checked.
//!
//! The AES and carry-less multiply values are the published FIPS-197 and Intel
//! white paper vectors, and on an x86-64 host with VAES and VPCLMULQDQ the
//! instructions are also run natively on random inputs. No AVX-IFMA host was
//! available: `VPMADD52*` is compared with the Intel SDM's Operation section
//! written out here.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;
const DATA: u64 = 0x5001_0000;

/// One instruction with ZMM2 = `a` and ZMM3 = `b` (or `b` at `[rdi]`) and
/// ZMM1 = `dest`; the ZMM1 it leaves.
fn run(code: &[u8], dest: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> [u8; 64] {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(1));
    emu.apply_linux_image(info).expect("image");
    emu.state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    bytes.resize(0x40, 0x90);
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.state.write_space(ram, DATA, b).expect("data");
    emu.pc = CODE;
    emu.write_register_u64("RDI", DATA).expect("rdi");
    // ZMM1 starts with ones above the YMM half so that zeroing shows.
    let mut zmm1 = [0xff; 64];
    zmm1[..32].copy_from_slice(dest);
    for (name, value) in [("ZMM1", &zmm1[..]), ("YMM2", &a[..]), ("YMM3", &b[..])] {
        let (space, offset, _) = emu.register_map[name];
        emu.state
            .write_space(space, offset, value)
            .expect("write register");
    }
    emu.run()
        .unwrap_or_else(|err| panic!("run {code:02x?}: {err:#}"));
    assert_eq!(emu.inst_count, 1, "{code:02x?}");
    let (space, offset, size) = emu.register_map["ZMM1"];
    emu.state
        .read_space(space, offset, size as usize)
        .expect("read ZMM1")
        .try_into()
        .expect("64 bytes")
}

/// The YMM result of `code`, with the bytes above it required to be zero.
fn ymm(code: &[u8], dest: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let out = run(code, dest, a, b);
    assert_eq!(out[32..], [0; 32], "bits above 255 of {code:02x?}");
    out[..32].try_into().expect("32 bytes")
}

/// VEX.256.66.0F38 `ymm1, ymm2, ymm3` and `ymm1, ymm2, [rdi]`.
fn aes_forms(opcode: u8) -> [[u8; 5]; 2] {
    [
        [0xc4, 0xe2, 0x6d, opcode, 0xcb],
        [0xc4, 0xe2, 0x6d, opcode, 0x0f],
    ]
}

/// VEX.256.66.0F3A 44, `ymm1, ymm2, ymm3, imm8` and `ymm1, ymm2, [rdi], imm8`.
fn clmul_forms(imm: u8) -> [[u8; 6]; 2] {
    [
        [0xc4, 0xe3, 0x6d, 0x44, 0xcb, imm],
        [0xc4, 0xe3, 0x6d, 0x44, 0x0f, imm],
    ]
}

fn lanes(low: u128, high: u128) -> [u8; 32] {
    let mut out = [0; 32];
    out[..16].copy_from_slice(&low.to_le_bytes());
    out[16..].copy_from_slice(&high.to_le_bytes());
    out
}

/// A block written as FIPS-197 prints it, first byte first.
fn block(hex: u128) -> u128 {
    u128::from_be_bytes(hex.to_le_bytes())
}

#[test]
fn vex_256_aes_rounds_match_fips_197_appendix_b() {
    // Rounds 1 and 2 of the encryption, one in each lane.
    let state = lanes(
        block(0x193de3bea0f4e22b9ac68d2ae9f84808),
        block(0xa49c7ff2689f352b6b5bea43026a5049),
    );
    let keys = lanes(
        block(0xa0fafe1788542cb123a339392a6c7605),
        block(0xf2c295f27a96b9435935807a7359f67f),
    );
    let next = lanes(
        block(0xa49c7ff2689f352b6b5bea43026a5049),
        block(0xaa8f5f0361dde3ef82d24ad26832469a),
    );
    // The last round (round 10), in both lanes.
    let last_state = lanes(
        block(0xeb40f21e592e38848ba113e71bc342d2),
        block(0xeb40f21e592e38848ba113e71bc342d2),
    );
    let last_key = lanes(
        block(0xd014f9a8c9ee2589e13f0cc8b6630ca6),
        block(0xd014f9a8c9ee2589e13f0cc8b6630ca6),
    );
    let ciphertext = block(0x3925841d02dc09fbdc118597196a0b32);
    for (opcode, a, b, expected) in [
        (0xdc, state, keys, next),
        (0xdd, last_state, last_key, lanes(ciphertext, ciphertext)),
    ] {
        for code in aes_forms(opcode) {
            assert_eq!(ymm(&code, &[0; 32], &a, &b), expected, "{code:02x?}");
        }
    }
}

#[test]
fn vex_256_carry_less_multiply_matches_the_white_paper() {
    // Intel, "Carry-Less Multiplication Instruction and its Usage for
    // Computing the GCM Mode", the PCLMULQDQ test vectors.
    let a = 0x7b5b5465_73745665_63746f72_5d53475d_u128;
    let b = 0x48692853_68617929_5b477565_726f6e5d_u128;
    // imm8[0] selects the quadword of the first source (`a`), imm8[4] that of
    // the second (`b`).
    let products = [
        (0x00, 0x1d4d84c8_5c3440c0_929633d5_d36f0451_u128),
        (0x01, 0x1a2bf6db_3a30862f_babf262d_f4b7d5c9),
        (0x10, 0x1bd17c8d_556ab5a1_7fa540ac_2a281315),
        (0x11, 0x1d1e1f2c_592e7c45_d66ee03e_410fd4ed),
    ];
    for (imm, product) in products {
        for code in clmul_forms(imm) {
            let out = ymm(&code, &[0; 32], &lanes(a, a), &lanes(b, b));
            assert_eq!(out, lanes(product, product), "{code:02x?}");
        }
    }
}

/// xorshift64*, so that runs repeat.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn block(&mut self) -> [u8; 32] {
        std::array::from_fn::<[u8; 8], 4, _>(|_| self.next().to_le_bytes())
            .concat()
            .try_into()
            .expect("32 bytes")
    }
}

/// Runs `instruction` (with `ymm0` = `a`, `ymm1` = `b`, result in `ymm2`) on
/// the host.
#[cfg(target_arch = "x86_64")]
macro_rules! native {
    ($instruction:literal, $a:expr, $b:expr) => {{
        let (a, b): (&[u8; 32], &[u8; 32]) = ($a, $b);
        let mut out = [0u8; 32];
        // SAFETY: the caller checked that the host has AVX, VAES and VPCLMULQDQ. The asm
        // reads 32 bytes from `a` and from `b` and writes 32 to `out`, all live arrays,
        // names every register it changes and does not use the stack.
        unsafe {
            std::arch::asm!(
                "vmovdqu ymm0, ymmword ptr [{a}]",
                "vmovdqu ymm1, ymmword ptr [{b}]",
                $instruction,
                "vmovdqu ymmword ptr [{out}], ymm2",
                a = in(reg) a.as_ptr(),
                b = in(reg) b.as_ptr(),
                out = in(reg) out.as_mut_ptr(),
                out("ymm0") _,
                out("ymm1") _,
                out("ymm2") _,
                options(nostack),
            );
        }
        out
    }};
}

#[cfg(target_arch = "x86_64")]
#[test]
fn vex_256_aes_and_carry_less_multiply_match_the_host() {
    if !(std::arch::is_x86_feature_detected!("avx")
        && std::arch::is_x86_feature_detected!("vaes")
        && std::arch::is_x86_feature_detected!("vpclmulqdq"))
    {
        eprintln!("skipped: the host has no VAES and VPCLMULQDQ");
        return;
    }
    type Native = fn(&[u8; 32], &[u8; 32]) -> [u8; 32];
    let cases: &[(Vec<u8>, Vec<u8>, Native)] = &[
        (
            aes_forms(0xdc)[0].into(),
            aes_forms(0xdc)[1].into(),
            |a, b| native!("vaesenc ymm2, ymm0, ymm1", a, b),
        ),
        (
            aes_forms(0xdd)[0].into(),
            aes_forms(0xdd)[1].into(),
            |a, b| native!("vaesenclast ymm2, ymm0, ymm1", a, b),
        ),
        (
            aes_forms(0xde)[0].into(),
            aes_forms(0xde)[1].into(),
            |a, b| native!("vaesdec ymm2, ymm0, ymm1", a, b),
        ),
        (
            aes_forms(0xdf)[0].into(),
            aes_forms(0xdf)[1].into(),
            |a, b| native!("vaesdeclast ymm2, ymm0, ymm1", a, b),
        ),
        (
            clmul_forms(0x00)[0].into(),
            clmul_forms(0x00)[1].into(),
            |a, b| native!("vpclmulqdq ymm2, ymm0, ymm1, 0x00", a, b),
        ),
        (
            clmul_forms(0x01)[0].into(),
            clmul_forms(0x01)[1].into(),
            |a, b| native!("vpclmulqdq ymm2, ymm0, ymm1, 0x01", a, b),
        ),
        (
            clmul_forms(0x10)[0].into(),
            clmul_forms(0x10)[1].into(),
            |a, b| native!("vpclmulqdq ymm2, ymm0, ymm1, 0x10", a, b),
        ),
        // Only bits 0 and 4 of imm8 select.
        (
            clmul_forms(0xff)[0].into(),
            clmul_forms(0xff)[1].into(),
            |a, b| native!("vpclmulqdq ymm2, ymm0, ymm1, 0xff", a, b),
        ),
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..16 {
        let (a, b) = (rng.block(), rng.block());
        for (register, memory, native) in cases {
            let expected = native(&a, &b);
            let code = if round % 2 == 0 { register } else { memory };
            assert_eq!(
                ymm(code, &[0; 32], &a, &b),
                expected,
                "{code:02x?} with {a:02x?} and {b:02x?}"
            );
        }
    }
}

/// `VPMADD52LUQ`/`HUQ`, VEX form (Intel SDM Vol. 2C): for each quadword,
/// `DEST := DEST + ZeroExtend64(temp128[51:0 or 103:52])` where
/// `temp128 := ZeroExtend64(SRC1[51:0]) * ZeroExtend64(SRC2[51:0])`.
fn madd52(dest: &[u8; 32], a: &[u8; 32], b: &[u8; 32], high: bool, quadwords: usize) -> [u8; 64] {
    const LOW_52: u64 = (1 << 52) - 1;
    let quadword = |x: &[u8; 32], i: usize| u64::from_le_bytes(x[i * 8..][..8].try_into().unwrap());
    let mut out = [0; 64];
    for i in 0..quadwords {
        let product = u128::from(quadword(a, i) & LOW_52) * u128::from(quadword(b, i) & LOW_52);
        let part = if high { product >> 52 } else { product } as u64 & LOW_52;
        let sum = quadword(dest, i).wrapping_add(part);
        out[i * 8..][..8].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

#[test]
fn avx_ifma_accumulates_the_low_and_high_52_bits() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut inputs: Vec<[[u8; 32]; 3]> = vec![
        // Every bit set: the bits above 51 of the sources must not count, and
        // the accumulation wraps.
        [[0xff; 32]; 3],
        [[0; 32], [0xff; 32], [0xff; 32]],
    ];
    inputs.extend((0..6).map(|_| [rng.block(), rng.block(), rng.block()]));
    for [dest, a, b] in &inputs {
        // (VEX.vvvv/L/pp byte, quadwords): xmm and ymm.
        for (vex, quadwords) in [(0xe9, 2), (0xed, 4)] {
            for (opcode, high) in [(0xb4, false), (0xb5, true)] {
                let expected = madd52(dest, a, b, high, quadwords);
                for modrm in [0xcb, 0x0f] {
                    let code = [0xc4, 0xe2, vex, opcode, modrm];
                    assert_eq!(run(&code, dest, a, b), expected, "{code:02x?}");
                }
            }
        }
    }
}
