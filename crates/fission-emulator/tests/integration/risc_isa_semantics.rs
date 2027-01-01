//! Single-instruction semantics of the SPARC, RISC-V, LoongArch, PowerPC, MIPS, Hexagon
//! and s390x SLEIGH specs.
//!
//! Every row failed before the spec fix it names (`scripts/sleigh/apply_sparcv9_delay_slot_and_pairs.py`,
//! `apply_riscv_float_moves_rounding_bitmanip.py`, `apply_loongarch_fma_sc_bytepick.py`,
//! `apply_ppc_reservation_xer_byte_reverse.py`, `apply_mips_word_count_and_fcc.py`,
//! `apply_fused_multiply_add_and_rounding.py`, `apply_hexagon_lane_operations.py`,
//! `apply_powerpc_altivec_operations.py`, `apply_powerpc_vsx_operations.py`,
//! `apply_loongarch_vector_operations.py`, `apply_s390x_operations.py`,
//! `apply_hexagon_circular_and_decbin.py`, `apply_sparc_vis_state.py`,
//! `apply_riscv_fclass_and_vector_config.py`, `apply_arm_mprofile_and_vfp.py`,
//! `apply_riscv_fmin_fmax.py`) or pins a neighbouring
//! value of the same instruction. The code bytes come from `llvm-mc`; the expected
//! values follow the architecture manuals those scripts cite and were checked against
//! `qemu-{sparc64,riscv64,loongarch64,ppc64le,mips64,hexagon,s390x}` 8.2.2. Hexagon's are worked out by
//! hand from the V68 instruction names and have QEMU as their only reference.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;
/// A mapped doubleword that starts as `Case::mem`; the rows that use it pass its address in.
const DATA: u64 = 0x8000;

struct Case {
    name: &'static str,
    code: &'static str,
    regs: &'static [(&'static str, u64)],
    mem: u64,
    out: (&'static str, u64),
}

/// A language and the branch to itself placed after each row's code, where the run stops.
struct Isa {
    language: &'static str,
    big_endian: bool,
    stop: &'static [u8],
    cases: &'static [Case],
}

fn run(isa: &Isa, case: &Case) -> Result<u64, String> {
    let language = isa.language;
    let mut code: Vec<u8> = (0..case.code.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&case.code[i..i + 2], 16).unwrap())
        .collect();
    let end = CODE + code.len() as u64;
    code.extend_from_slice(isa.stop);
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.clone()))
        .format("raw")
        .is_64bit(true)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(language)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), language);
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(64));
    let ram = emu.state.ram_space();
    emu.state.page_map.map_region(CODE, 0x1000, prot::RWX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    emu.state.write_space(ram, CODE, &code).unwrap();
    let mem = if isa.big_endian {
        case.mem.to_be_bytes()
    } else {
        case.mem.to_le_bytes()
    };
    emu.state.write_space(ram, DATA, &mem).unwrap();
    for &(reg, value) in case.regs {
        emu.write_register_u64(reg, value).unwrap();
    }
    emu.pc = CODE;
    let outcome = emu.run_until_pc(end).map_err(|e| format!("{e:#}"))?;
    if emu.pc != end {
        return Err(format!("stopped at {:#x}: {outcome:?}", emu.pc));
    }
    emu.read_register_u64(case.out.0).map_err(|e| e.to_string())
}

fn check(isa: &Isa) {
    let wrong: Vec<String> = isa
        .cases
        .iter()
        .filter_map(|case| {
            let got = run(isa, case);
            (got != Ok(case.out.1)).then(|| {
                let shown = got.map_or_else(|e| e, |v| format!("{v:#x}"));
                format!(
                    "{}: {} = {shown}, expected {:#x}",
                    case.name, case.out.0, case.out.1
                )
            })
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{}: {} of {} rows wrong:\n{}",
        isa.language,
        wrong.len(),
        isa.cases.len(),
        wrong.join("\n")
    );
}

const RV64_MINMAX_CASES: &[Case] = &[
    Case {
        name: "fmin.s of two NaNs is canonical",
        code: "5306b528530506e0",
        regs: &[("fa0", 0xffffffff7fc00001), ("fa1", 0xffffffff7f800001)],
        mem: 0x0,
        out: ("a0", 0x7fc00000),
    },
    Case {
        name: "fmax.s of two NaNs is canonical",
        code: "5316b528530506e0",
        regs: &[("fa0", 0xffffffffffc00001), ("fa1", 0xffffffff7fc00002)],
        mem: 0x0,
        out: ("a0", 0x7fc00000),
    },
    Case {
        name: "fmin.s(-0, +0)",
        code: "5306b528530506e0",
        regs: &[("fa0", 0xffffffff80000000), ("fa1", 0xffffffff00000000)],
        mem: 0x0,
        out: ("a0", 0xffffffff80000000),
    },
    Case {
        name: "fmax.s(+0, -0)",
        code: "5316b528530506e0",
        regs: &[("fa0", 0xffffffff00000000), ("fa1", 0xffffffff80000000)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    Case {
        name: "fmin.s with one NaN",
        code: "5306b528530506e0",
        regs: &[("fa0", 0xffffffff7fc00000), ("fa1", 0xffffffff3f800000)],
        mem: 0x0,
        out: ("a0", 0x3f800000),
    },
    Case {
        name: "fadd.s of a NaN is canonical",
        code: "5376b500530506e0",
        regs: &[("fa0", 0xffffffffffc00001), ("fa1", 0xffffffff3f800000)],
        mem: 0x0,
        out: ("a0", 0x7fc00000),
    },
    Case {
        name: "fmin.d of two NaNs is canonical",
        code: "5306b52a530506e2",
        regs: &[("fa0", 0x7ff8000000000001), ("fa1", 0x7ff0000000000001)],
        mem: 0x0,
        out: ("a0", 0x7ff8000000000000),
    },
    Case {
        name: "fadd.d of a NaN is canonical",
        code: "5376b502530506e2",
        regs: &[("fa0", 0xfff8000000000001), ("fa1", 0x3ff0000000000000)],
        mem: 0x0,
        out: ("a0", 0x7ff8000000000000),
    },
];

const THUMB_CASES: &[Case] = &[
    Case {
        name: "msr psplim reads back",
        code: "81f30b88eff30b80",
        regs: &[("r1", 0x20000100)],
        mem: 0x0,
        out: ("r0", 0x20000100),
    },
    Case {
        name: "lsrs.w r0, r1, #32",
        code: "5fea1100",
        regs: &[("r0", 0x7), ("r1", 0x80000000)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "lsrs.w #32 carries bit 31",
        code: "5fea11004ff0000040f10000",
        regs: &[("r1", 0x80000000)],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "lsrs.w #32 clears the carry",
        code: "5fea11004ff0000040f10000",
        regs: &[("r1", 0x7fffffff)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "msr apsr_nzcvq replaces the flags",
        code: "81f3008882f30088eff30080",
        regs: &[("r1", 0xf8000000), ("r2", 0x40000000)],
        mem: 0x0,
        out: ("r0", 0x40000000),
    },
    Case {
        name: "msr primask 1 reads 1",
        code: "81f31088eff31080",
        regs: &[("r1", 0x1)],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "msr primask 0 unmasks",
        code: "81f3108882f31088eff31080",
        regs: &[("r1", 0x1), ("r2", 0x0)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "primask out of reset",
        code: "eff31080",
        regs: &[("r0", 0x7)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "cpsid i sets primask",
        code: "72b6eff31080",
        regs: &[],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "msr faultmask 1 reads 1",
        code: "81f31388eff31380",
        regs: &[("r1", 0x1)],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "faultmask out of reset",
        code: "eff31380",
        regs: &[("r0", 0x7)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "strex after a strex fails",
        code: "d1e84f0fc1e8420f41e80000",
        regs: &[("r1", 0x8000)],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "strex after clrex fails",
        code: "51e8000fbff32f8f41e80000",
        regs: &[("r1", 0x8000)],
        mem: 0x0,
        out: ("r0", 0x1),
    },
    Case {
        name: "strex after ldrex succeeds",
        code: "51e8000f41e80000",
        regs: &[("r1", 0x8000)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "ldaex reopens the monitor",
        code: "bff32f8fd1e8ef0f41e80000",
        regs: &[("r1", 0x8000)],
        mem: 0x0,
        out: ("r0", 0x0),
    },
    Case {
        name: "vfma rounds once",
        code: "a0ee201a",
        regs: &[("s0", 0x3f800800), ("s1", 0x3f800800), ("s2", 0xbf801000)],
        mem: 0x0,
        out: ("s2", 0x33800000),
    },
    Case {
        name: "vfms rounds once",
        code: "a0ee601a",
        regs: &[("s0", 0x3f800800), ("s1", 0x3f800800), ("s2", 0x3f801000)],
        mem: 0x0,
        out: ("s2", 0xb3800000),
    },
    Case {
        name: "vfnma rounds once",
        code: "90ee601a",
        regs: &[("s0", 0x3f800800), ("s1", 0x3f800800), ("s2", 0xbf801000)],
        mem: 0x0,
        out: ("s2", 0xb3800000),
    },
    Case {
        name: "vfnms rounds once",
        code: "90ee201a",
        regs: &[("s0", 0x3f800800), ("s1", 0x3f800800), ("s2", 0x3f801000)],
        mem: 0x0,
        out: ("s2", 0x33800000),
    },
    Case {
        name: "vfma takes the addend's NaN first",
        code: "a0ee201a",
        regs: &[("s0", 0x7fc00001), ("s1", 0x3f800000), ("s2", 0x7fc00002)],
        mem: 0x0,
        out: ("s2", 0x7fc00002),
    },
    Case {
        name: "vmls negates the product's NaN",
        code: "00ee601a",
        regs: &[("s0", 0x7fc00001), ("s1", 0x3f800000), ("s2", 0x3f800000)],
        mem: 0x0,
        out: ("s2", 0xffc00001),
    },
    Case {
        name: "vnmls adds the product to the negated d",
        code: "10ee201a",
        regs: &[("s0", 0x7fc00001), ("s1", 0x3f800000), ("s2", 0x3f800000)],
        mem: 0x0,
        out: ("s2", 0x7fc00001),
    },
    Case {
        name: "vcvtr rounds 1.5 to even",
        code: "bdee401a",
        regs: &[("s0", 0x3fc00000)],
        mem: 0x0,
        out: ("s2", 0x2),
    },
    Case {
        name: "vcvtr rounds 2.5 to even",
        code: "bdee401a",
        regs: &[("s0", 0x40200000)],
        mem: 0x0,
        out: ("s2", 0x2),
    },
    Case {
        name: "vcvt truncates",
        code: "bdeec01a",
        regs: &[("s0", 0x3fc00000)],
        mem: 0x0,
        out: ("s2", 0x1),
    },
    Case {
        name: "vcvtr.u32",
        code: "bcee401a",
        regs: &[("s0", 0x3fc00000)],
        mem: 0x0,
        out: ("s2", 0x2),
    },
    Case {
        name: "vcvtr toward zero",
        code: "e1ee101abdee401a",
        regs: &[("r1", 0xc00000), ("s0", 0x3fc00000)],
        mem: 0x0,
        out: ("s2", 0x1),
    },
    Case {
        name: "vadd toward zero",
        code: "e1ee101a30ee201a",
        regs: &[("r1", 0xc00000), ("s0", 0x3f800000), ("s1", 0x34400000)],
        mem: 0x0,
        out: ("s2", 0x3f800001),
    },
];

const A32_CASES: &[Case] = &[Case {
    name: "A32 strex after ldrex succeeds",
    code: "9f0f91e1900f81e1",
    regs: &[("r1", 0x8000)],
    mem: 0x0,
    out: ("r0", 0x0),
}];

/// VFP to a 32-bit integer, which the ARMv7 and ARMv8 specs define apart.
const VCVT_CASES: &[Case] = &[
    Case {
        name: "vcvt.u32.f32 of 3e9",
        code: "bceec01a",
        regs: &[("s0", 0x4f32d05e)],
        mem: 0x0,
        out: ("s2", 0xb2d05e00),
    },
    Case {
        name: "vcvt.u32.f32 of a negative is 0",
        code: "bceec01a",
        regs: &[("s0", 0xbf800000)],
        mem: 0x0,
        out: ("s2", 0x0),
    },
    Case {
        name: "vcvt.u32.f32 of 2^32 saturates",
        code: "bceec01a",
        regs: &[("s0", 0x4f800000)],
        mem: 0x0,
        out: ("s2", 0xffffffff),
    },
    Case {
        name: "vcvt.s32.f64 truncates",
        code: "bdeec01b",
        regs: &[("d0", 0xc00d99999999999a)],
        mem: 0x0,
        out: ("s2", 0xfffffffd),
    },
    Case {
        name: "vcvt.s32.f64 of a NaN is 0",
        code: "bdeec01b",
        regs: &[("d0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("s2", 0x0),
    },
    Case {
        name: "vcvt.u32.f64 of 3e9",
        code: "bceec01b",
        regs: &[("d0", 0x41e65a0bc0000000)],
        mem: 0x0,
        out: ("s2", 0xb2d05e00),
    },
    Case {
        name: "vcvtr.s32.f64 rounds 2.5 to even",
        code: "bdee401b",
        regs: &[("d0", 0x4004000000000000)],
        mem: 0x0,
        out: ("s2", 0x2),
    },
    Case {
        name: "vcvtr.u32.f64 rounds 3.5 to even",
        code: "bcee401b",
        regs: &[("d0", 0x400c000000000000)],
        mem: 0x0,
        out: ("s2", 0x4),
    },
];

const VCVT_V7M: Isa = Isa {
    language: "ARM:LE:32:Cortex",
    cases: VCVT_CASES,
    ..THUMB
};

const VCVT_V8M: Isa = Isa {
    cases: VCVT_CASES,
    ..THUMB
};

const THUMB_STLEX_CASES: &[Case] = &[
    Case {
        name: "stlex after clrex fails",
        code: "d1e8ef0fbff32f8fc1e8e02f",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlex after clrex stores nothing",
        code: "d1e8ef0fbff32f8fc1e8e42f0868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x55667788),
    },
    Case {
        name: "stlex without a load-exclusive fails",
        code: "bff32f8fc1e8e02f",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlex after ldaex succeeds",
        code: "d1e8ef0fc1e8e02f",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x0),
    },
    Case {
        name: "stlex after ldaex stores",
        code: "d1e8ef0fc1e8e42f0868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0xaabbccdd),
    },
    Case {
        name: "strex after a stlex fails",
        code: "d1e8ef0fc1e8e42f41e80020",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexb after clrex fails",
        code: "d1e8cf0fbff32f8fc1e8c02f",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexb after ldaexb stores a byte",
        code: "d1e8cf0fc1e8c42f0868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x556677dd),
    },
    Case {
        name: "stlexh after clrex fails",
        code: "d1e8df0fbff32f8fc1e8d02f",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexh after ldaexh stores a halfword",
        code: "d1e8df0fc1e8d42f0868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x5566ccdd),
    },
    Case {
        name: "stlexd after clrex fails",
        code: "d1e8ff45bff32f8fc1e8f023",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexd stores Rt at the lower address",
        code: "d1e8ff45c1e8f0230868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0xaabbccdd),
    },
    Case {
        name: "stlexd stores Rt2 in the next word",
        code: "d1e8ff45c1e8f0234868",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x99887766),
    },
    Case {
        name: "ldaexd loads Rt from the lower address",
        code: "d1e8ff452046",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x55667788),
    },
];
const A32_STLEX_CASES: &[Case] = &[
    Case {
        name: "stlex after clrex fails",
        code: "9f0e91e11ff07ff5920e81e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlex after clrex stores nothing",
        code: "9f0e91e11ff07ff5924e81e1000091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x55667788),
    },
    Case {
        name: "stlex without a load-exclusive fails",
        code: "1ff07ff5920e81e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlex after ldaex succeeds",
        code: "9f0e91e1920e81e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x0),
    },
    Case {
        name: "stlex after ldaex stores",
        code: "9f0e91e1924e81e1000091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0xaabbccdd),
    },
    Case {
        name: "strex after a stlex fails",
        code: "9f0e91e1924e81e1920f81e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexb after clrex fails",
        code: "9f0ed1e11ff07ff5920ec1e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexb after ldaexb stores a byte",
        code: "9f0ed1e1924ec1e1000091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x556677dd),
    },
    Case {
        name: "stlexh after clrex fails",
        code: "9f0ef1e11ff07ff5920ee1e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexh after ldaexh stores a halfword",
        code: "9f0ef1e1924ee1e1000091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x5566ccdd),
    },
    Case {
        name: "stlexd after clrex fails",
        code: "9f4eb1e11ff07ff5920ea1e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexd stores Rt at the lower address",
        code: "9f4eb1e1920ea1e1000091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0xaabbccdd),
    },
    Case {
        name: "stlexd stores Rt2 in the next word",
        code: "9f4eb1e1920ea1e1040091e5",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x99887766),
    },
    Case {
        name: "ldaexd loads Rt from the lower address",
        code: "9f4eb1e10400a0e1",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x55667788),
    },
];
const A32_BE_PAIR_CASES: &[Case] = &[
    Case {
        name: "stlexd after clrex fails",
        code: "e1b14e9ff57ff01fe1a10e92",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x1),
    },
    Case {
        name: "stlexd stores Rt at the lower address",
        code: "e1b14e9fe1a10e92e5910000",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0xaabbccdd),
    },
    Case {
        name: "stlexd stores Rt2 in the next word",
        code: "e1b14e9fe1a10e92e5910004",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x99887766),
    },
    Case {
        name: "ldaexd loads Rt from the lower address",
        code: "e1b14e9fe1a00004",
        regs: &[("r1", 0x8000), ("r2", 0xaabbccdd), ("r3", 0x99887766)],
        mem: 0x1122334455667788,
        out: ("r0", 0x11223344),
    },
];

const THUMB_STLEX: Isa = Isa {
    cases: THUMB_STLEX_CASES,
    ..THUMB
};

const A32_STLEX: Isa = Isa {
    language: "ARM:LE:32:v8",
    cases: A32_STLEX_CASES,
    ..A32
};

const A32_BE_PAIR: Isa = Isa {
    language: "ARM:BE:32:v8",
    big_endian: true,
    stop: &[0xea, 0xff, 0xff, 0xfe],
    cases: A32_BE_PAIR_CASES,
};

const THUMB: Isa = Isa {
    language: "ARM:LE:32:v8-m",
    big_endian: false,
    stop: &[0xfe, 0xe7],
    cases: THUMB_CASES,
};

const A32: Isa = Isa {
    language: "ARM:LE:32:v7",
    big_endian: false,
    stop: &[0xfe, 0xff, 0xff, 0xea],
    cases: A32_CASES,
};

const RV64_MINMAX: Isa = Isa {
    cases: RV64_MINMAX_CASES,
    ..RV64
};

const SPARC: Isa = Isa {
    language: "sparc:BE:64:default",
    big_endian: true,
    stop: &[0x10, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
    cases: SPARC_CASES,
};

const RV64: Isa = Isa {
    language: "RISCV:LE:64:default",
    big_endian: false,
    stop: &[0x6f, 0x00, 0x00, 0x00],
    cases: RV64_CASES,
};

const RV64_CLASSIFY: Isa = Isa {
    cases: RV64_CLASSIFY_CASES,
    ..RV64
};

const RV64_VECTOR_CONFIG: Isa = Isa {
    cases: RV64_VECTOR_CONFIG_CASES,
    ..RV64
};

const RV32_CLASSIFY: Isa = Isa {
    language: "RISCV:LE:32:default",
    cases: RV32_CLASSIFY_CASES,
    ..RV64
};

const RV32_VECTOR_CONFIG: Isa = Isa {
    language: "RISCV:LE:32:default",
    cases: RV32_VECTOR_CONFIG_CASES,
    ..RV64
};

const LOONG: Isa = Isa {
    language: "Loongarch:LE:64:lp64d",
    big_endian: false,
    stop: &[0x00, 0x00, 0x00, 0x50],
    cases: LOONG_CASES,
};

const LOONG_VECTOR: Isa = Isa {
    cases: LOONG_VECTOR_CASES,
    ..LOONG
};

const PPC: Isa = Isa {
    language: "PowerPC:LE:64:default",
    big_endian: false,
    stop: &[0x00, 0x00, 0x00, 0x48],
    cases: PPC_CASES,
};

const PPC_VECTOR: Isa = Isa {
    cases: PPC_VECTOR_CASES,
    ..PPC
};

const MIPS: Isa = Isa {
    language: "MIPS:BE:64:default",
    big_endian: true,
    stop: &[0x10, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00],
    cases: MIPS_CASES,
};

const MIPS_R6: Isa = Isa {
    language: "MIPS:BE:64:R6",
    big_endian: true,
    stop: &[0x10, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00],
    cases: MIPS_R6_CASES,
};

const HEXAGON: Isa = Isa {
    language: "Hexagon:LE:32:default",
    big_endian: false,
    stop: &[0x00, 0xc0, 0x00, 0x58],
    cases: HEXAGON_CASES,
};

const S390X: Isa = Isa {
    language: "s390x:BE:64:default",
    big_endian: true,
    stop: &[0xa7, 0xf4, 0x00, 0x00],
    cases: S390X_CASES,
};

const RV64_FLOAT_CASES: &[Case] = &[
    Case {
        name: "fdiv.d, frm = rup",
        code: "73d021005375b51a",
        regs: &[("fa0", 0x3ff0000000000000), ("fa1", 0x4008000000000000)],
        mem: 0x0,
        out: ("fa0", 0x3fd5555555555556),
    },
    Case {
        name: "fmadd.d, frm = rup",
        code: "73d021004375b562",
        regs: &[
            ("fa0", 0x3ff0000000000000),
            ("fa1", 0x3ff0000000000000),
            ("fa2", 0x3c30000000000000),
        ],
        mem: 0x0,
        out: ("fa0", 0x3ff0000000000001),
    },
    Case {
        name: "fsub.d, exact zero under frm = rdn",
        code: "735021005375b50a",
        regs: &[("fa0", 0x3ff0000000000000), ("fa1", 0x3ff0000000000000)],
        mem: 0x0,
        out: ("fa0", 0x8000000000000000),
    },
    Case {
        name: "fmax.s orders -0 below +0",
        code: "5315b528",
        regs: &[("fa0", 0xffffffff00000000), ("fa1", 0xffffffff80000000)],
        mem: 0x0,
        out: ("fa0", 0xffffffff00000000),
    },
    Case {
        name: "fmin.d of two NaNs is canonical",
        code: "5305b52a",
        regs: &[("fa0", 0x7ff8000000001234), ("fa1", 0x7ff8000000001234)],
        mem: 0x0,
        out: ("fa0", 0x7ff8000000000000),
    },
    Case {
        name: "fcvt.d.lu of a wide source, frm = rup",
        code: "73d02100537535d2",
        regs: &[("a0", 0x20000000000001)],
        mem: 0x0,
        out: ("fa0", 0x4340000000000001),
    },
    Case {
        name: "fcvt.s.lu of a wide source, frm = rup",
        code: "73d02100537535d0",
        regs: &[("a0", 0x1000001)],
        mem: 0x0,
        out: ("fa0", 0xffffffff4b800001),
    },
    Case {
        name: "fcvt.d.lu rne under frm = rup",
        code: "73d02100530535d2",
        regs: &[("a0", 0x20000000000001)],
        mem: 0x0,
        out: ("fa0", 0x4340000000000000),
    },
    Case {
        name: "fadd.d rne under frm = rup",
        code: "73d021005305b502",
        regs: &[("fa0", 0x3ff0000000000000), ("fa1", 0x3c30000000000000)],
        mem: 0x0,
        out: ("fa0", 0x3ff0000000000000),
    },
    Case {
        name: "fmadd.d rne under frm = rup",
        code: "73d021004385c56a",
        regs: &[
            ("fa1", 0x3ff0000000000000),
            ("fa2", 0x3ff0000000000000),
            ("fa3", 0x3c30000000000000),
        ],
        mem: 0x0,
        out: ("fa0", 0x3ff0000000000000),
    },
    Case {
        name: "fadd.d rup under frm = rne",
        code: "5335b502",
        regs: &[("fa0", 0x3ff0000000000000), ("fa1", 0x3c30000000000000)],
        mem: 0x0,
        out: ("fa0", 0x3ff0000000000001),
    },
];

const PPC_FLOAT_CASES: &[Case] = &[
    Case {
        name: "fdiv, RN = +inf",
        code: "0c2180ff241021fc",
        regs: &[("f1", 0x3ff0000000000000), ("f2", 0x4008000000000000)],
        mem: 0x0,
        out: ("f1", 0x3fd5555555555556),
    },
    Case {
        name: "fmadd, RN = +inf",
        code: "0c2180ffba1821fc",
        regs: &[
            ("f1", 0x3ff0000000000000),
            ("f2", 0x3ff0000000000000),
            ("f3", 0x3c30000000000000),
        ],
        mem: 0x0,
        out: ("f1", 0x3ff0000000000001),
    },
    Case {
        name: "fnmadd keeps a QNaN's sign",
        code: "be1821fc",
        regs: &[
            ("f1", 0x7ff8000000000000),
            ("f2", 0x3ff0000000000000),
            ("f3", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("f1", 0x7ff8000000000000),
    },
    Case {
        name: "fnmsubs keeps a QNaN's sign",
        code: "bc1821ec",
        regs: &[
            ("f1", 0x7ff8000000000000),
            ("f2", 0x3ff0000000000000),
            ("f3", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("f1", 0x7ff8000000000000),
    },
    Case {
        name: "xsnmaddadp keeps a QNaN's sign",
        code: "081d22f0",
        regs: &[
            ("f1", 0x7ff8000000000000),
            ("f2", 0x3ff0000000000000),
            ("f3", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("f1", 0x7ff8000000000000),
    },
    Case {
        name: "lfs keeps an SNaN signaling",
        code: "000024c0",
        regs: &[("r4", 0x8000)],
        mem: 0x7f800001,
        out: ("f1", 0x7ff0000020000000),
    },
    Case {
        name: "stfs keeps an SNaN signaling",
        code: "000024d000006480",
        regs: &[("r4", 0x8000), ("f1", 0x7ff0000020000000)],
        mem: 0x0,
        out: ("r3", 0x7f800001),
    },
    Case {
        name: "stfs takes bits without rounding",
        code: "000024d000006480",
        regs: &[("r4", 0x8000), ("f1", 0x3ff000001fffffff)],
        mem: 0x0,
        out: ("r3", 0x3f800000),
    },
    Case {
        name: "fcfidu of a wide source, RN = +inf",
        code: "0c2180ff9c1720fc",
        regs: &[("f2", 0x20000000000001)],
        mem: 0x0,
        out: ("f1", 0x4340000000000001),
    },
    Case {
        name: "fcfidus of a wide source, RN = +inf",
        code: "0c2180ff9c1720ec",
        regs: &[("f2", 0x1000001)],
        mem: 0x0,
        out: ("f1", 0x4170000020000000),
    },
    Case {
        name: "xscvuxdsp of a wide source, RN = +inf",
        code: "0c2180ffa01420f0",
        regs: &[("f2", 0x1000001)],
        mem: 0x0,
        out: ("f1", 0x4170000020000000),
    },
];

const SPARC_FLOAT_CASES: &[Case] = &[
    Case {
        name: "ldx %fsr sets RD = +inf",
        code: "1b200000da730000c30b000081a009c2",
        regs: &[
            ("o4", 0x8000),
            ("fd0", 0x3ff0000000000000),
            ("fd2", 0x4008000000000000),
        ],
        mem: 0x0,
        out: ("fd0", 0x3fd5555555555556),
    },
    Case {
        name: "umulcc takes xcc from 64 bits",
        code: "90d2000991408000",
        regs: &[("o0", 0x10000), ("o1", 0x10000)],
        mem: 0x0,
        out: ("o0", 0x4),
    },
    Case {
        name: "udiv saturates",
        code: "8180200590720009",
        regs: &[("o0", 0x0), ("o1", 0x1)],
        mem: 0x0,
        out: ("o0", 0xffffffff),
    },
    Case {
        name: "sdivcc saturates and sets V",
        code: "8180200190fa000993408000",
        regs: &[("o0", 0x0), ("o1", 0x1)],
        mem: 0x0,
        out: ("o0", 0x7fffffff),
    },
    Case {
        name: "sdivcc overflow icc.V",
        code: "8180200190fa000993408000",
        regs: &[("o0", 0x0), ("o1", 0x1)],
        mem: 0x0,
        out: ("o1", 0x2),
    },
    Case {
        name: "sdivcc of -2^63 by -1",
        code: "90fa0009",
        regs: &[("Y", 0x80000000), ("o0", 0x0), ("o1", 0xffffffffffffffff)],
        mem: 0x0,
        out: ("o0", 0x7fffffff),
    },
    Case {
        name: "sdiv saturates below",
        code: "81803ffb907a0009",
        regs: &[("o0", 0x0), ("o1", 0x1)],
        mem: 0x0,
        out: ("o0", 0xffffffff80000000),
    },
    Case {
        name: "sdivcc of a negative dividend",
        code: "81803fff90fa0009",
        regs: &[("o0", 0xfffffff8), ("o1", 0x2)],
        mem: 0x0,
        out: ("o0", 0xfffffffffffffffc),
    },
    Case {
        name: "udivcc sets icc.N and not V for a quotient that fits",
        code: "8180200090f2000993408000",
        regs: &[("o0", 0xffffffff), ("o1", 0x1)],
        mem: 0x0,
        out: ("o1", 0x8),
    },
];

const S390X_FLOAT_CASES: &[Case] = &[
    Case {
        name: "adbr, FPC = +inf",
        code: "b2990002b31a0002",
        regs: &[("f0", 0x3ff0000000000000), ("f2", 0x3c30000000000000)],
        mem: 0x0,
        out: ("f0", 0x3ff0000000000001),
    },
    Case {
        name: "madbr cancellation, FPC = -inf",
        code: "b2990003b31e0024",
        regs: &[
            ("f0", 0xbff0000000000000),
            ("f2", 0x3ff0000000000000),
            ("f4", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("f0", 0x8000000000000000),
    },
    Case {
        name: "cdlgbr of a wide source, FPC = +inf",
        code: "b2990002b3a10002",
        regs: &[("r2", 0x20000000000001)],
        mem: 0x0,
        out: ("f0", 0x4340000000000001),
    },
    Case {
        name: "celgbr of a wide source, FPC = +inf",
        code: "b2990002b3a00002",
        regs: &[("r2", 0x1000001)],
        mem: 0x0,
        out: ("f0", 0x4b80000100000000),
    },
    Case {
        name: "ledbra M3 = 4 under FPC = +inf",
        code: "b2990002b3444002",
        regs: &[("f2", 0x3ff0000000400000)],
        mem: 0x0,
        out: ("f0", 0x3f80000000000000),
    },
    Case {
        name: "cdgbra M3 = 4 under FPC = +inf",
        code: "b2990002b3a54002",
        regs: &[("r2", 0x20000000000001)],
        mem: 0x0,
        out: ("f0", 0x4340000000000000),
    },
    Case {
        name: "cegbra M3 = 4 under FPC = +inf",
        code: "b2990002b3a44002",
        regs: &[("r2", 0x1000001)],
        mem: 0x0,
        out: ("f0", 0x4b80000000000000),
    },
    Case {
        name: "cdgbra M3 = 6 under FPC = nearest",
        code: "b3a56002",
        regs: &[("r2", 0x20000000000001)],
        mem: 0x0,
        out: ("f0", 0x4340000000000001),
    },
    Case {
        name: "vcdgb M5 = 4 under FPC = +inf",
        code: "b2990002e702004030c3",
        regs: &[("f2", 0x20000000000001)],
        mem: 0x0,
        out: ("f0", 0x4340000000000000),
    },
];

/// `apply_ppc_fnm_nan_and_single_format.py`, `apply_riscv_fmin_fmax.py`,
/// `apply_sparc_muldiv32_and_fsr.py`, and the guest rounding mode in the emulator.
#[test]
fn float_rounding_modes_nan_formats_and_divide_overflow() {
    check(&Isa {
        cases: RV64_FLOAT_CASES,
        ..RV64
    });
    check(&Isa {
        cases: PPC_FLOAT_CASES,
        ..PPC
    });
    check(&Isa {
        cases: SPARC_FLOAT_CASES,
        ..SPARC
    });
    check(&Isa {
        cases: S390X_FLOAT_CASES,
        ..S390X
    });
}

#[test]
fn sparc_v9_delay_slots_pairs_and_conversions() {
    check(&SPARC);
}

#[test]
fn riscv_float_moves_conversions_and_bitmanip() {
    check(&RV64);
}

#[test]
fn riscv_fclass_sets_one_bit_of_the_class_mask() {
    check(&RV64_CLASSIFY);
    check(&RV32_CLASSIFY);
}

/// `vl` for VLEN = 256, the width of the spec's vector registers: `min(AVL, VLMAX)`.
#[test]
fn riscv_vector_configuration_writes_rd_vl_and_vtype() {
    check(&RV64_VECTOR_CONFIG);
    check(&RV32_VECTOR_CONFIG);
}

#[test]
fn loongarch_fused_multiply_store_conditional_and_byte_pick() {
    check(&LOONG);
}

#[test]
fn loongarch_vectors_out_of_extended_operations() {
    check(&LOONG_VECTOR);
}

#[test]
fn powerpc_reservations_xer_and_byte_reverse() {
    check(&PPC);
}

#[test]
fn powerpc_vectors_out_of_extended_operations() {
    check(&PPC_VECTOR);
}

#[test]
fn mips64_word_counts_and_fp_conditions() {
    check(&MIPS);
}

#[test]
fn hexagon_scalar_core_out_of_extended_operations() {
    check(&HEXAGON);
}

#[test]
fn s390x_storage_strings_rounding_and_vectors() {
    check(&S390X);
}

#[test]
fn mips64_release_6_invalid_conversions() {
    check(&MIPS_R6);
}

/// A quiet NaN operand of a LoongArch fused operation is the result, as QEMU
/// gives it.
#[test]
fn a_loongarch_fused_operation_propagates_its_nan_operand() {
    // fmadd.d $fa0, $fa1, $fa2, $fa3
    let case = Case {
        name: "fmadd_of_a_quiet_nan",
        code: "20882108",
        regs: &[("fa1", 0x7ff8000000000001)],
        mem: 0x0,
        out: ("fa0", 0x7ff8000000000001),
    };
    assert_eq!(run(&LOONG, &case), Ok(case.out.1));
}

const SPARC_CASES: &[Case] = &[
    // alignaddr %o0,%o1,%o2
    Case {
        name: "alignaddr_aligns_the_sum_down",
        code: "95b20309",
        regs: &[("o0", 0x8003), ("o1", 0x2)],
        mem: 0x0,
        out: ("o2", 0x8000),
    },
    Case {
        name: "alignaddr_records_the_offset_in_gsr",
        code: "95b20309",
        regs: &[("o0", 0x8003), ("o1", 0x2)],
        mem: 0x0,
        out: ("GSR", 0x5),
    },
    // alignaddr %o0,%o1,%g0
    Case {
        name: "alignaddr_to_g0_still_sets_gsr",
        code: "81b20309",
        regs: &[("o0", 0x8003), ("o1", 0x2)],
        mem: 0x0,
        out: ("GSR", 0x5),
    },
    Case {
        name: "alignaddr_to_g0_leaves_g0_zero",
        code: "81b20309",
        regs: &[("o0", 0x8003), ("o1", 0x2)],
        mem: 0x0,
        out: ("g0", 0x0),
    },
    // alignaddrl %o0,%o1,%o2
    Case {
        name: "alignaddrl_records_the_negated_offset_in_gsr",
        code: "95b20349",
        regs: &[("o0", 0x8003), ("o1", 0x2)],
        mem: 0x0,
        out: ("GSR", 0x3),
    },
    // faligndata %f0,%f2,%f4
    Case {
        name: "faligndata_extracts_at_gsr_align",
        code: "89b00902",
        regs: &[
            ("GSR", 0x1b),
            ("fd0", 0x0011223344556677),
            ("fd2", 0x8899aabbccddeeff),
        ],
        mem: 0x0,
        out: ("fd4", 0x33445566778899aa),
    },
    Case {
        name: "faligndata_at_offset_zero_keeps_the_first_source",
        code: "89b00902",
        regs: &[
            ("GSR", 0x18),
            ("fd0", 0x0011223344556677),
            ("fd2", 0x8899aabbccddeeff),
        ],
        mem: 0x0,
        out: ("fd4", 0x0011223344556677),
    },
    // brz,pt %o0, 1f; mov 1, %o0; mov 2, %o1; 1: nop
    Case {
        name: "brz_tests_the_register_before_the_delay_slot",
        code: "02ca0003901020019210200201000000",
        regs: &[("o0", 0x0), ("o1", 0x9)],
        mem: 0x0,
        out: ("o1", 0x9),
    },
    // subcc %o0, %o1, %g0; bcs,pt %xcc, 1f; addcc %g0, 0, %g0; mov 2, %o1; 1: nop
    Case {
        name: "bcs_tests_the_flag_before_the_delay_slot",
        code: "80a200090a680003808020009210200201000000",
        regs: &[("o0", 0x0), ("o1", 0x9)],
        mem: 0x0,
        out: ("o1", 0x9),
    },
    // subcc %o0, %o1, %g0; bneg 1f; addcc %g0, 0, %g0; mov 2, %o1; 1: nop
    Case {
        name: "bneg_icc_tests_the_flag_before_the_delay_slot",
        code: "80a200090c800003808020009210200201000000",
        regs: &[("o0", 0x0), ("o1", 0x9)],
        mem: 0x0,
        out: ("o1", 0x9),
    },
    // casx [%o1], %o2, %o0; ldx [%o1], %o3; sllx %o0, 8, %o0; or %o0, %o3, %o0
    Case {
        name: "casx_uses_the_plain_address",
        code: "d1f2500ad65a4000912a30089012000b",
        regs: &[("o0", 0x7), ("o1", 0x8000), ("o2", 0x5)],
        mem: 0x5,
        out: ("o0", 0x507),
    },
    // ldd [%o1], %f0; fdtoi %f0, %f2; st %f2, [%o1]; lduw [%o1], %o0
    Case {
        name: "fdtoi_writes_a_single_register",
        code: "c11a400085a01a40c5224000d0024000",
        regs: &[("o1", 0x8000)],
        mem: 0xc01e000000000000,
        out: ("o0", 0xfffffff9),
    },
    // ld [%o1], %f1; fstox %f1, %f2; std %f2, [%o1]; ldx [%o1], %o0
    Case {
        name: "fstox_writes_a_double_register",
        code: "c302400085a01021c53a4000d05a4000",
        regs: &[("o1", 0x8000)],
        mem: 0xc0f0000000000000,
        out: ("o0", 0xfffffffffffffff9),
    },
    // ldd [%o1], %o2
    Case {
        name: "ldd_loads_the_even_register",
        code: "d41a4000",
        regs: &[("o1", 0x8000)],
        mem: 0x1122334455667788,
        out: ("o2", 0x11223344),
    },
    // ldd [%o1], %o2
    Case {
        name: "ldd_loads_the_odd_register",
        code: "d41a4000",
        regs: &[("o1", 0x8000)],
        mem: 0x1122334455667788,
        out: ("o3", 0x55667788),
    },
    // std %o2, [%o1]; ldx [%o1], %o0
    Case {
        name: "std_stores_both_registers",
        code: "d43a4000d05a4000",
        regs: &[
            ("o1", 0x8000),
            ("o2", 0xffffffff11223344),
            ("o3", 0xffffffff55667788),
        ],
        mem: 0x0,
        out: ("o0", 0x1122334455667788),
    },
];

const RV64_CASES: &[Case] = &[
    // fmv.d.x fa0, a0; fmv.x.d a0, fa0
    Case {
        name: "fmv_x_d_copies_the_bits",
        code: "530505f2530505e2",
        regs: &[("a0", 0x8123456789abcdef)],
        mem: 0x0,
        out: ("a0", 0x8123456789abcdef),
    },
    // fmv.w.x fa0, a0; fmv.x.w a0, fa0
    Case {
        name: "fmv_x_w_sign_extends",
        code: "530505f0530505e0",
        regs: &[("a0", 0x89abcdef)],
        mem: 0x0,
        out: ("a0", 0xffffffff89abcdef),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rne
    Case {
        name: "fcvt_w_d_rne_11",
        code: "530505f2530505c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rne
    Case {
        name: "fcvt_l_s_rne_12",
        code: "530505f0530525c0",
        regs: &[("a0", 0x40200000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rne
    Case {
        name: "fcvt_w_d_rne_13",
        code: "530505f2530505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rne
    Case {
        name: "fcvt_l_s_rne_14",
        code: "530505f0530525c0",
        regs: &[("a0", 0xbfc00000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rne
    Case {
        name: "fcvt_w_d_rne_15",
        code: "530505f2530505c2",
        regs: &[("a0", 0xc004000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rne
    Case {
        name: "fcvt_l_s_rne_16",
        code: "530505f0530525c0",
        regs: &[("a0", 0xc0200000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_17",
        code: "530505f2531505c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rtz
    Case {
        name: "fcvt_l_s_rtz_18",
        code: "530505f0531525c0",
        regs: &[("a0", 0x40200000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_19",
        code: "530505f2531505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rtz
    Case {
        name: "fcvt_l_s_rtz_20",
        code: "530505f0531525c0",
        regs: &[("a0", 0xbfc00000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_21",
        code: "530505f2531505c2",
        regs: &[("a0", 0xc004000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rtz
    Case {
        name: "fcvt_l_s_rtz_22",
        code: "530505f0531525c0",
        regs: &[("a0", 0xc0200000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rdn
    Case {
        name: "fcvt_w_d_rdn_23",
        code: "530505f2532505c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rdn
    Case {
        name: "fcvt_l_s_rdn_24",
        code: "530505f0532525c0",
        regs: &[("a0", 0x40200000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rdn
    Case {
        name: "fcvt_w_d_rdn_25",
        code: "530505f2532505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rdn
    Case {
        name: "fcvt_l_s_rdn_26",
        code: "530505f0532525c0",
        regs: &[("a0", 0xbfc00000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rdn
    Case {
        name: "fcvt_w_d_rdn_27",
        code: "530505f2532505c2",
        regs: &[("a0", 0xc004000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffd),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rdn
    Case {
        name: "fcvt_l_s_rdn_28",
        code: "530505f0532525c0",
        regs: &[("a0", 0xc0200000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffd),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rup
    Case {
        name: "fcvt_w_d_rup_29",
        code: "530505f2533505c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x3),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rup
    Case {
        name: "fcvt_l_s_rup_30",
        code: "530505f0533525c0",
        regs: &[("a0", 0x40200000)],
        mem: 0x0,
        out: ("a0", 0x3),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rup
    Case {
        name: "fcvt_w_d_rup_31",
        code: "530505f2533505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rup
    Case {
        name: "fcvt_l_s_rup_32",
        code: "530505f0533525c0",
        regs: &[("a0", 0xbfc00000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rup
    Case {
        name: "fcvt_w_d_rup_33",
        code: "530505f2533505c2",
        regs: &[("a0", 0xc004000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rup
    Case {
        name: "fcvt_l_s_rup_34",
        code: "530505f0533525c0",
        regs: &[("a0", 0xc0200000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rmm
    Case {
        name: "fcvt_w_d_rmm_35",
        code: "530505f2534505c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x3),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rmm
    Case {
        name: "fcvt_l_s_rmm_36",
        code: "530505f0534525c0",
        regs: &[("a0", 0x40200000)],
        mem: 0x0,
        out: ("a0", 0x3),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rmm
    Case {
        name: "fcvt_w_d_rmm_37",
        code: "530505f2534505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rmm
    Case {
        name: "fcvt_l_s_rmm_38",
        code: "530505f0534525c0",
        regs: &[("a0", 0xbfc00000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rmm
    Case {
        name: "fcvt_w_d_rmm_39",
        code: "530505f2534505c2",
        regs: &[("a0", 0xc004000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffd),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rmm
    Case {
        name: "fcvt_l_s_rmm_40",
        code: "530505f0534525c0",
        regs: &[("a0", 0xc0200000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffd),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_41",
        code: "530505f2531505c2",
        regs: &[("a0", 0x4415af1d78b58c40)],
        mem: 0x0,
        out: ("a0", 0x7fffffff),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_42",
        code: "530505f2531505c2",
        regs: &[("a0", 0xc415af1d78b58c40)],
        mem: 0x0,
        out: ("a0", 0xffffffff80000000),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_43",
        code: "530505f2531505c2",
        regs: &[("a0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("a0", 0x7fffffff),
    },
    // fmv.d.x fa0, a0; fcvt.l.d a0, fa0, rtz
    Case {
        name: "fcvt_l_d_rtz_44",
        code: "530505f2531525c2",
        regs: &[("a0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("a0", 0x7fffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.l.d a0, fa0, rtz
    Case {
        name: "fcvt_l_d_rtz_45",
        code: "530505f2531525c2",
        regs: &[("a0", 0xc415af1d78b58c40)],
        mem: 0x0,
        out: ("a0", 0x8000000000000000),
    },
    // fmv.w.x fa0, a0; fcvt.l.s a0, fa0, rtz
    Case {
        name: "fcvt_l_s_rtz_46",
        code: "530505f0531525c0",
        regs: &[("a0", 0x60ad78ec)],
        mem: 0x0,
        out: ("a0", 0x7fffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.wu.d a0, fa0, rtz
    Case {
        name: "fcvt_wu_d_rtz_47",
        code: "530505f2531515c2",
        regs: &[("a0", 0x41e65a0bc0000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffb2d05e00),
    },
    // fmv.d.x fa0, a0; fcvt.wu.d a0, fa0, rtz
    Case {
        name: "fcvt_wu_d_rtz_48",
        code: "530505f2531515c2",
        regs: &[("a0", 0xbff0000000000000)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // fmv.d.x fa0, a0; fcvt.wu.d a0, fa0, rtz
    Case {
        name: "fcvt_wu_d_rtz_49",
        code: "530505f2531515c2",
        regs: &[("a0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.w.x fa0, a0; fcvt.wu.s a0, fa0, rup
    Case {
        name: "fcvt_wu_s_rup_50",
        code: "530505f0533515c0",
        regs: &[("a0", 0x4f6e6b28)],
        mem: 0x0,
        out: ("a0", 0xffffffffee6b2800),
    },
    // fmv.w.x fa0, a0; fcvt.lu.s a0, fa0, rtz
    Case {
        name: "fcvt_lu_s_rtz_51",
        code: "530505f0531535c0",
        regs: &[("a0", 0x5f502ab5)],
        mem: 0x0,
        out: ("a0", 0xd02ab50000000000),
    },
    // fmv.d.x fa0, a0; fcvt.lu.d a0, fa0, rtz
    Case {
        name: "fcvt_lu_d_rtz_52",
        code: "530505f2531535c2",
        regs: &[("a0", 0xc008000000000000)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // fmv.d.x fa0, a0; fcvt.lu.d a0, fa0, rtz
    Case {
        name: "fcvt_lu_d_rtz_53",
        code: "530505f2531535c2",
        regs: &[("a0", 0x4415af1d78b58c40)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.lu.d a0, fa0, rne
    Case {
        name: "fcvt_lu_d_rne_54",
        code: "530505f2530535c2",
        regs: &[("a0", 0x4004000000000000)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    // fsrmi 2; fmv.d.x fa0, a0; fcvt.w.d a0, fa0, dyn
    Case {
        name: "fcvt_dyn_reads_frm",
        code: "73502100530505f2537505c2",
        regs: &[("a0", 0xbff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffffe),
    },
    // fmv.w.x fa0, a0; fcvt.w.s a0, fa0, rtz
    Case {
        name: "fcvt_w_s_rtz_nan_is_the_maximum",
        code: "530505f0531505c0",
        regs: &[("a0", 0x7fc00000)],
        mem: 0x0,
        out: ("a0", 0x7fffffff),
    },
    // fmv.d.x fa0, a0; fcvt.w.d a0, fa0, rtz
    Case {
        name: "fcvt_w_d_rtz_negative_infinity",
        code: "530505f2531505c2",
        regs: &[("a0", 0xfff0000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffff80000000),
    },
    // fmv.d.x fa0, a0; fcvt.wu.d a0, fa0, rtz
    Case {
        name: "fcvt_wu_d_rtz_two_to_the_32",
        code: "530505f2531515c2",
        regs: &[("a0", 0x41f0000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.d.x fa0, a0; fcvt.wu.d a0, fa0, rtz
    Case {
        name: "fcvt_wu_d_rtz_above_minus_one",
        code: "530505f2531515c2",
        regs: &[("a0", 0xbfe0000000000000)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // fmv.d.x fa0, a0; fcvt.lu.d a0, fa0, rtz
    Case {
        name: "fcvt_lu_d_rtz_two_to_the_63",
        code: "530505f2531535c2",
        regs: &[("a0", 0x43e0000000000000)],
        mem: 0x0,
        out: ("a0", 0x8000000000000000),
    },
    // fmv.d.x fa0, a0; fcvt.lu.d a0, fa0, rtz
    Case {
        name: "fcvt_lu_d_rtz_nan_is_the_maximum",
        code: "530505f2531535c2",
        regs: &[("a0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // fmv.w.x fa0, a0; fcvt.lu.s a0, fa0, rtz
    Case {
        name: "fcvt_lu_s_rtz_negative_infinity",
        code: "530505f0531535c0",
        regs: &[("a0", 0xff800000)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // auipc ra, 0; addi ra, ra, 10; c.jalr ra; li a0, 7; nop
    Case {
        name: "c_jalr_ra_reads_its_target_first",
        code: "97000000a90082901d450100",
        regs: &[("a0", 0x0)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // andn a0, a0, a1
    Case {
        name: "andn",
        code: "3375b540",
        regs: &[("a0", 0x8122334455667788), ("a1", 0xff)],
        mem: 0x0,
        out: ("a0", 0x8122334455667700),
    },
    // orn a0, a0, a1
    Case {
        name: "orn",
        code: "3365b540",
        regs: &[("a0", 0x8122334455667788), ("a1", 0xff)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffff88),
    },
    // xnor a0, a0, a1
    Case {
        name: "xnor",
        code: "3345b540",
        regs: &[("a0", 0x8122334455667788), ("a1", 0xff)],
        mem: 0x0,
        out: ("a0", 0x7eddccbbaa998888),
    },
    // clz a0, a0
    Case {
        name: "clz",
        code: "13150560",
        regs: &[("a0", 0x1), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x3f),
    },
    // clz a0, a0
    Case {
        name: "clz_zero",
        code: "13150560",
        regs: &[("a0", 0x0), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    // ctz a0, a0
    Case {
        name: "ctz",
        code: "13151560",
        regs: &[("a0", 0x100), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    // ctz a0, a0
    Case {
        name: "ctz_zero",
        code: "13151560",
        regs: &[("a0", 0x0), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    // cpop a0, a0
    Case {
        name: "cpop",
        code: "13152560",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    // clzw a0, a0
    Case {
        name: "clzw",
        code: "1b150560",
        regs: &[("a0", 0x5566778800000001), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x1f),
    },
    // ctzw a0, a0
    Case {
        name: "ctzw",
        code: "1b151560",
        regs: &[("a0", 0x100000000), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    // cpopw a0, a0
    Case {
        name: "cpopw",
        code: "1b152560",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    // max a0, a0, a1
    Case {
        name: "max",
        code: "3365b50a",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x1)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    // maxu a0, a0, a1
    Case {
        name: "maxu",
        code: "3375b50a",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x1)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // min a0, a0, a1
    Case {
        name: "min",
        code: "3345b50a",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x1)],
        mem: 0x0,
        out: ("a0", 0xffffffffffffffff),
    },
    // minu a0, a0, a1
    Case {
        name: "minu",
        code: "3355b50a",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x1)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    // rol a0, a0, a1
    Case {
        name: "rol",
        code: "3315b560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x44)],
        mem: 0x0,
        out: ("a0", 0x1223344556677888),
    },
    // ror a0, a0, a1
    Case {
        name: "ror",
        code: "3355b560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x44)],
        mem: 0x0,
        out: ("a0", 0x8812233445566778),
    },
    // rori a0, a0, 36
    Case {
        name: "rori",
        code: "13554562",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x4556677888122334),
    },
    // ror a0, a0, a1
    Case {
        name: "ror_by_zero",
        code: "3355b560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x40)],
        mem: 0x0,
        out: ("a0", 0x8122334455667788),
    },
    // rolw a0, a0, a1
    Case {
        name: "rolw",
        code: "3b15b560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x24)],
        mem: 0x0,
        out: ("a0", 0x56677885),
    },
    // rorw a0, a0, a1
    Case {
        name: "rorw",
        code: "3b55b560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x4)],
        mem: 0x0,
        out: ("a0", 0xffffffff85566778),
    },
    // roriw a0, a0, 8
    Case {
        name: "roriw",
        code: "1b558560",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xffffffff88556677),
    },
    // bclr a0, a0, a1
    Case {
        name: "bclr",
        code: "3315b548",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x7f)],
        mem: 0x0,
        out: ("a0", 0x7fffffffffffffff),
    },
    // bclri a0, a0, 40
    Case {
        name: "bclri",
        code: "1315854a",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xfffffeffffffffff),
    },
    // bext a0, a0, a1
    Case {
        name: "bext",
        code: "3355b548",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x3f)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    // bexti a0, a0, 3
    Case {
        name: "bexti",
        code: "13553548",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    // binv a0, a0, a1
    Case {
        name: "binv",
        code: "3315b568",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x3f)],
        mem: 0x0,
        out: ("a0", 0x122334455667788),
    },
    // binvi a0, a0, 40
    Case {
        name: "binvi",
        code: "1315856a",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x8122324455667788),
    },
    // bset a0, a0, a1
    Case {
        name: "bset",
        code: "3315b528",
        regs: &[("a0", 0x0), ("a1", 0x3f)],
        mem: 0x0,
        out: ("a0", 0x8000000000000000),
    },
    // bseti a0, a0, 40
    Case {
        name: "bseti",
        code: "1315852a",
        regs: &[("a0", 0x0), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x10000000000),
    },
    // sext.b a0, a0
    Case {
        name: "sext_b",
        code: "13154560",
        regs: &[("a0", 0x1f0), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffffff0),
    },
    // sext.h a0, a0
    Case {
        name: "sext_h",
        code: "13155560",
        regs: &[("a0", 0x1f000), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xfffffffffffff000),
    },
    // zext.h a0, a0
    Case {
        name: "zext_h",
        code: "3b450508",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x7788),
    },
    // rev8 a0, a0
    Case {
        name: "rev8",
        code: "1355856b",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0x8877665544332281),
    },
    // orc.b a0, a0
    Case {
        name: "orc_b",
        code: "13557528",
        regs: &[("a0", 0x100200000ff0080), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xff00ff0000ff00ff),
    },
    // sh1add a0, a0, a1
    Case {
        name: "sh1add",
        code: "3325b520",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x2446688aaccef15),
    },
    // sh1add.uw a0, a0, a1
    Case {
        name: "sh1add_uw",
        code: "3b25b520",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x200000003),
    },
    // sh2add a0, a0, a1
    Case {
        name: "sh2add",
        code: "3345b520",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x488cd115599de25),
    },
    // sh2add.uw a0, a0, a1
    Case {
        name: "sh2add_uw",
        code: "3b45b520",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x400000001),
    },
    // sh3add a0, a0, a1
    Case {
        name: "sh3add",
        code: "3365b520",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x9119a22ab33bc45),
    },
    // sh3add.uw a0, a0, a1
    Case {
        name: "sh3add_uw",
        code: "3b65b520",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x7fffffffd),
    },
    // add.uw a0, a0, a1
    Case {
        name: "add_uw",
        code: "3b05b508",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x100000004),
    },
    // slli.uw a0, a0, 4
    Case {
        name: "slli_uw",
        code: "1b154508",
        regs: &[("a0", 0xffffffffffffffff), ("a1", 0x0)],
        mem: 0x0,
        out: ("a0", 0xffffffff0),
    },
    // fmadd.d fa0, fa1, fa2, fa3
    Case {
        name: "fmadd_d_rounds_once",
        code: "43f5c56a",
        regs: &[
            ("fa1", 0x3ff0000000400000),
            ("fa2", 0x3fefffffff800000),
            ("fa3", 0xbff0000000000000),
        ],
        mem: 0x0,
        out: ("fa0", 0xbc30000000000000),
    },
    // fnmsub.d fa0, fa1, fa2, fa3
    Case {
        name: "fnmsub_d_rounds_once",
        code: "4bf5c56a",
        regs: &[
            ("fa1", 0x3ff0000000400000),
            ("fa2", 0x3fefffffff800000),
            ("fa3", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("fa0", 0x3c30000000000000),
    },
    // fmadd.s fa0, fa1, fa2, fa3
    Case {
        name: "fmadd_s_rounds_once_and_is_boxed",
        code: "43f5c568",
        regs: &[
            ("fa1", 0xffffffff3f800400),
            ("fa2", 0xffffffff3f7ff800),
            ("fa3", 0xffffffffbf800000),
        ],
        mem: 0x0,
        out: ("fa0", 0xffffffffb2800000),
    },
    // fadd.s fa0, fa1, fa2
    Case {
        name: "fadd_s_is_boxed",
        code: "53f5c500",
        regs: &[("fa1", 0xffffffff3f800000), ("fa2", 0xffffffff40000000)],
        mem: 0x0,
        out: ("fa0", 0xffffffff40400000),
    },
];

const RV64_CLASSIFY_CASES: &[Case] = &[
    // fmv.{w,d}.x fa0, a0; fclass.{s,d} a0, fa0
    Case {
        name: "fclass_s_negative_infinity",
        code: "530505f0531505e0",
        regs: &[("a0", 0xff800000)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    Case {
        name: "fclass_s_negative_normal",
        code: "530505f0531505e0",
        regs: &[("a0", 0xc0490fdb)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    Case {
        name: "fclass_s_negative_subnormal",
        code: "530505f0531505e0",
        regs: &[("a0", 0x80000001)],
        mem: 0x0,
        out: ("a0", 0x4),
    },
    Case {
        name: "fclass_s_negative_zero",
        code: "530505f0531505e0",
        regs: &[("a0", 0x80000000)],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    Case {
        name: "fclass_s_positive_zero",
        code: "530505f0531505e0",
        regs: &[("a0", 0x0)],
        mem: 0x0,
        out: ("a0", 0x10),
    },
    Case {
        name: "fclass_s_positive_subnormal",
        code: "530505f0531505e0",
        regs: &[("a0", 0x7fffff)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    Case {
        name: "fclass_s_positive_normal",
        code: "530505f0531505e0",
        regs: &[("a0", 0x800000)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    Case {
        name: "fclass_s_positive_infinity",
        code: "530505f0531505e0",
        regs: &[("a0", 0x7f800000)],
        mem: 0x0,
        out: ("a0", 0x80),
    },
    Case {
        name: "fclass_s_signaling_nan",
        code: "530505f0531505e0",
        regs: &[("a0", 0xffa00001)],
        mem: 0x0,
        out: ("a0", 0x100),
    },
    Case {
        name: "fclass_s_quiet_nan",
        code: "530505f0531505e0",
        regs: &[("a0", 0x7fc00000)],
        mem: 0x0,
        out: ("a0", 0x200),
    },
    Case {
        name: "fclass_d_negative_infinity",
        code: "530505f2531505e2",
        regs: &[("a0", 0xfff0000000000000)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    Case {
        name: "fclass_d_negative_normal",
        code: "530505f2531505e2",
        regs: &[("a0", 0xc00921fb54442d18)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
    Case {
        name: "fclass_d_negative_subnormal",
        code: "530505f2531505e2",
        regs: &[("a0", 0x8000000000000001)],
        mem: 0x0,
        out: ("a0", 0x4),
    },
    Case {
        name: "fclass_d_negative_zero",
        code: "530505f2531505e2",
        regs: &[("a0", 0x8000000000000000)],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    Case {
        name: "fclass_d_positive_zero",
        code: "530505f2531505e2",
        regs: &[("a0", 0x0)],
        mem: 0x0,
        out: ("a0", 0x10),
    },
    Case {
        name: "fclass_d_positive_subnormal",
        code: "530505f2531505e2",
        regs: &[("a0", 0xfffffffffffff)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    Case {
        name: "fclass_d_positive_normal",
        code: "530505f2531505e2",
        regs: &[("a0", 0x10000000000000)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    Case {
        name: "fclass_d_positive_infinity",
        code: "530505f2531505e2",
        regs: &[("a0", 0x7ff0000000000000)],
        mem: 0x0,
        out: ("a0", 0x80),
    },
    Case {
        name: "fclass_d_signaling_nan",
        code: "530505f2531505e2",
        regs: &[("a0", 0x7ff0000000000001)],
        mem: 0x0,
        out: ("a0", 0x100),
    },
    Case {
        name: "fclass_d_quiet_nan",
        code: "530505f2531505e2",
        regs: &[("a0", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("a0", 0x200),
    },
    // A single that is not NaN-boxed is the canonical NaN.
    Case {
        name: "fclass_s_unboxed",
        code: "530505f2531505e0",
        regs: &[("a0", 0x3f800000)],
        mem: 0x0,
        out: ("a0", 0x200),
    },
    Case {
        name: "fclass_s_half_boxed",
        code: "530505f2531505e0",
        regs: &[("a0", 0xfffffffe3f800000)],
        mem: 0x0,
        out: ("a0", 0x200),
    },
];

const RV64_VECTOR_CONFIG_CASES: &[Case] = &[
    // vsetvli a0, a1, e32, m1, ta, ma
    Case {
        name: "vsetvli_grants_vlmax",
        code: "57f5050d",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    // vsetvli a0, a1, e32, m1, ta, ma
    Case {
        name: "vsetvli_grants_a_short_avl",
        code: "57f5050d",
        regs: &[("a1", 0x5)],
        mem: 0x0,
        out: ("a0", 0x5),
    },
    // vsetvli a0, zero, e8, m1, ta, ma
    Case {
        name: "vsetvli_x0_asks_for_vlmax",
        code: "5775000c",
        regs: &[("a0", 0x3)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    // vsetivli a0, 17, e32, m1, ta, ma
    Case {
        name: "vsetivli_immediate_avl",
        code: "57f508cd",
        regs: &[],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    // vsetivli a0, 17, e8, m1, ta, ma
    Case {
        name: "vsetivli_immediate_below_vlmax",
        code: "57f508cc",
        regs: &[],
        mem: 0x0,
        out: ("a0", 0x11),
    },
    // vsetvl a0, a0, a1 (e32, m8, ta, ma)
    Case {
        name: "vsetvl_type_from_register",
        code: "5775b580",
        regs: &[("a0", 0x3e8), ("a1", 0xd3)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    // vsetvl a0, zero, a1
    Case {
        name: "vsetvl_x0_asks_for_vlmax",
        code: "5775b080",
        regs: &[("a1", 0xd3)],
        mem: 0x0,
        out: ("a0", 0x40),
    },
    // vsetvl a1, a0, a1: rd is rs2
    Case {
        name: "vsetvl_rd_is_the_type_register",
        code: "d775b580",
        regs: &[("a0", 0x7), ("a1", 0xd0)],
        mem: 0x0,
        out: ("a1", 0x7),
    },
    // vsetvli a1, a1, e32, m8, tu, mu: rd is rs1
    Case {
        name: "vsetvli_rd_is_the_avl",
        code: "d7f53501",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a1", 0x40),
    },
    // vsetvli zero, a0, e16, m2, ta, ma; csrr a0, vl
    Case {
        name: "vl_is_written",
        code: "5770950c732500c2",
        regs: &[("a0", 0x64)],
        mem: 0x0,
        out: ("a0", 0x20),
    },
    // vsetvli a0, a1, e32, m1, ta, ma; csrr a0, vtype
    Case {
        name: "vtype_is_written",
        code: "57f5050d732510c2",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0xd0),
    },
    // vsetivli zero, 31, e8, mf2, ta, ma; csrr a0, vl
    Case {
        name: "vsetivli_writes_vl_without_rd",
        code: "57f07fcc732500c2",
        regs: &[],
        mem: 0x0,
        out: ("a0", 0x10),
    },
    // csrwi vstart, 3; vsetvli a0, a1, e32, m1, ta, ma; csrr a0, vstart
    Case {
        name: "vstart_is_reset",
        code: "73d0810057f5050d73258000",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // vsetvli t0, a1, e8, m2; vsetvli zero, zero, e16, m4; csrr a0, vl
    Case {
        name: "x0_x0_keeps_vl",
        code: "d7f2150c5770a00c732500c2",
        regs: &[("a1", 0x32)],
        mem: 0x0,
        out: ("a0", 0x32),
    },
    // vsetvli a0, a1, e64, mf8, ta, ma: SEW > LMUL * VLEN
    Case {
        name: "unsupported_type_grants_nothing",
        code: "57f5d50d",
        regs: &[("a0", 0x7), ("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x0),
    },
    // vsetvli a0, a1, e64, mf8, ta, ma; csrr a0, vtype
    Case {
        name: "unsupported_type_sets_vill",
        code: "57f5d50d732510c2",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x8000000000000000),
    },
    // vsetvl a0, a0, a1: a reserved bit of the type
    Case {
        name: "reserved_type_bit_sets_vill",
        code: "5775b580732510c2",
        regs: &[("a0", 0x64), ("a1", 0x100)],
        mem: 0x0,
        out: ("a0", 0x8000000000000000),
    },
];

const RV32_CLASSIFY_CASES: &[Case] = &[
    // fmv.w.x fa0, a0; fclass.s a0, fa0
    Case {
        name: "rv32_fclass_s_negative_infinity",
        code: "530505f0531505e0",
        regs: &[("a0", 0xff800000)],
        mem: 0x0,
        out: ("a0", 0x1),
    },
    // fcvt.d.w fa0, a0; fclass.d a0, fa0
    Case {
        name: "rv32_fclass_d_negative_normal",
        code: "530505d2531505e2",
        regs: &[("a0", 0xffffffff)],
        mem: 0x0,
        out: ("a0", 0x2),
    },
];

const RV32_VECTOR_CONFIG_CASES: &[Case] = &[
    // vsetvli a0, a1, e32, m1, ta, ma
    Case {
        name: "rv32_vsetvli",
        code: "57f5050d",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x8),
    },
    // vsetvli a0, a1, e64, mf8, ta, ma; csrr a0, vtype
    Case {
        name: "rv32_vill_is_bit_31",
        code: "57f5d50d732510c2",
        regs: &[("a1", 0x64)],
        mem: 0x0,
        out: ("a0", 0x80000000),
    },
];

const LOONG_CASES: &[Case] = &[
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fmadd.d $fa0, $fa0, $fa1, $fa2; movfr2gr.d $a0, $fa0
    Case {
        name: "fmadd_d_adds_the_register",
        code: "80a81401a1a81401c2a814010004210804b81401",
        regs: &[
            ("a0", 0x4000000000000000),
            ("a1", 0x4008000000000000),
            ("a2", 0x4010000000000000),
        ],
        mem: 0x0,
        out: ("a0", 0x4024000000000000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fmadd.s $fa0, $fa0, $fa1, $fa2; movfr2gr.s $a0, $fa0; bstrpick.d $a0, $a0, 31, 0
    Case {
        name: "fmadd_s_adds_the_register",
        code: "80a81401a1a81401c2a814010004110804b414018400df00",
        regs: &[("a0", 0x40000000), ("a1", 0x40400000), ("a2", 0x40800000)],
        mem: 0x0,
        out: ("a0", 0x41200000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fmsub.d $fa0, $fa0, $fa1, $fa2; movfr2gr.d $a0, $fa0
    Case {
        name: "fmsub_d_adds_the_register",
        code: "80a81401a1a81401c2a814010004610804b81401",
        regs: &[
            ("a0", 0x4000000000000000),
            ("a1", 0x4008000000000000),
            ("a2", 0x4010000000000000),
        ],
        mem: 0x0,
        out: ("a0", 0x4000000000000000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fmsub.s $fa0, $fa0, $fa1, $fa2; movfr2gr.s $a0, $fa0; bstrpick.d $a0, $a0, 31, 0
    Case {
        name: "fmsub_s_adds_the_register",
        code: "80a81401a1a81401c2a814010004510804b414018400df00",
        regs: &[("a0", 0x40000000), ("a1", 0x40400000), ("a2", 0x40800000)],
        mem: 0x0,
        out: ("a0", 0x40000000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fnmadd.d $fa0, $fa0, $fa1, $fa2; movfr2gr.d $a0, $fa0
    Case {
        name: "fnmadd_d_adds_the_register",
        code: "80a81401a1a81401c2a814010004a10804b81401",
        regs: &[
            ("a0", 0x4000000000000000),
            ("a1", 0x4008000000000000),
            ("a2", 0x4010000000000000),
        ],
        mem: 0x0,
        out: ("a0", 0xc024000000000000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fnmadd.s $fa0, $fa0, $fa1, $fa2; movfr2gr.s $a0, $fa0; bstrpick.d $a0, $a0, 31, 0
    Case {
        name: "fnmadd_s_adds_the_register",
        code: "80a81401a1a81401c2a814010004910804b414018400df00",
        regs: &[("a0", 0x40000000), ("a1", 0x40400000), ("a2", 0x40800000)],
        mem: 0x0,
        out: ("a0", 0xc1200000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fnmsub.d $fa0, $fa0, $fa1, $fa2; movfr2gr.d $a0, $fa0
    Case {
        name: "fnmsub_d_adds_the_register",
        code: "80a81401a1a81401c2a814010004e10804b81401",
        regs: &[
            ("a0", 0x4000000000000000),
            ("a1", 0x4008000000000000),
            ("a2", 0x4010000000000000),
        ],
        mem: 0x0,
        out: ("a0", 0xc000000000000000),
    },
    // movgr2fr.d $fa0, $a0; movgr2fr.d $fa1, $a1; movgr2fr.d $fa2, $a2; fnmsub.s $fa0, $fa0, $fa1, $fa2; movfr2gr.s $a0, $fa0; bstrpick.d $a0, $a0, 31, 0
    Case {
        name: "fnmsub_s_adds_the_register",
        code: "80a81401a1a81401c2a814010004d10804b414018400df00",
        regs: &[("a0", 0x40000000), ("a1", 0x40400000), ("a2", 0x40800000)],
        mem: 0x0,
        out: ("a0", 0xc0000000),
    },
    // ll.w $a0, $a1, 0; sc.w $a2, $a1, 0; ld.wu $a0, $a1, 0; slli.d $a0, $a0, 4; or $a0, $a0, $a2
    Case {
        name: "sc_w_reports_success",
        code: "a4000020a6000021a400802a8410410084181500",
        regs: &[("a1", 0x8000), ("a2", 0x6)],
        mem: 0x5,
        out: ("a0", 0x61),
    },
    // ll.d $a0, $a1, 0; sc.d $a2, $a1, 0; ld.d $a0, $a1, 0; slli.d $a0, $a0, 4; or $a0, $a0, $a2
    Case {
        name: "sc_d_reports_success",
        code: "a4000022a6000023a400c0288410410084181500",
        regs: &[("a1", 0x8000), ("a2", 0x6)],
        mem: 0x5,
        out: ("a0", 0x61),
    },
    // bytepick.w $a0, $a0, $a1, 1
    Case {
        name: "bytepick_w",
        code: "84940800",
        regs: &[("a0", 0x11223344), ("a1", 0x55667788)],
        mem: 0x0,
        out: ("a0", 0x66778811),
    },
    // bytepick.w $a0, $a0, $a1, 0
    Case {
        name: "bytepick_w_zero",
        code: "84140800",
        regs: &[("a0", 0x11223344), ("a1", 0x95667788)],
        mem: 0x0,
        out: ("a0", 0xffffffff95667788),
    },
    // bytepick.d $a0, $a0, $a1, 3
    Case {
        name: "bytepick_d",
        code: "84940d00",
        regs: &[("a0", 0x1122334455667788), ("a1", 0x99aabbccddeeff00)],
        mem: 0x0,
        out: ("a0", 0xccddeeff00112233),
    },
    // bytepick.d $a0, $a0, $a1, 0
    Case {
        name: "bytepick_d_zero",
        code: "84140c00",
        regs: &[("a0", 0x1122334455667788), ("a1", 0x99aabbccddeeff00)],
        mem: 0x0,
        out: ("a0", 0x99aabbccddeeff00),
    },
    // revh.d $a0, $a0
    Case {
        name: "revh_d",
        code: "84440000",
        regs: &[("a0", 0x1122334455667788)],
        mem: 0x0,
        out: ("a0", 0x7788556633441122),
    },
    // revh.2w $a0, $a0
    Case {
        name: "revh_2w",
        code: "84400000",
        regs: &[("a0", 0x1122334455667788)],
        mem: 0x0,
        out: ("a0", 0x3344112277885566),
    },
    // fmadd.d $fa0, $fa1, $fa2, $fa3
    Case {
        name: "fmadd_d_rounds_once",
        code: "20882108",
        regs: &[
            ("fa1", 0x3ff0000000400000),
            ("fa2", 0x3fefffffff800000),
            ("fa3", 0xbff0000000000000),
        ],
        mem: 0x0,
        out: ("fa0", 0xbc30000000000000),
    },
    // ftintrne.w.d $fa0, $fa1
    Case {
        name: "ftintrne_takes_the_even_neighbour",
        code: "20c81a01",
        regs: &[("fa1", 0x4004000000000000)],
        mem: 0x0,
        out: ("fa0", 0x2),
    },
    // ftintrm.l.s $fa0, $fa1
    Case {
        name: "ftintrm_l_s_rounds_down_to_64_bits",
        code: "20241a01",
        regs: &[("fa1", 0xbfc00000)],
        mem: 0x0,
        out: ("fa0", 0xfffffffffffffffe),
    },
    // ftint.w.d $fa0, $fa1
    Case {
        name: "ftint_rounds_up_when_fcsr_says_so",
        code: "20081b01",
        regs: &[("fcsr", 0x200), ("fa1", 0x3ff4000000000000)],
        mem: 0x0,
        out: ("fa0", 0x2),
    },
    // frint.d $fa0, $fa1
    Case {
        name: "frint_keeps_a_large_value",
        code: "20481e01",
        regs: &[("fa1", 0x7e37e43c8800759c)],
        mem: 0x0,
        out: ("fa0", 0x7e37e43c8800759c),
    },
    // frint.d $fa0, $fa1
    Case {
        name: "frint_keeps_the_sign_of_zero",
        code: "20481e01",
        regs: &[("fa1", 0xbfd0000000000000)],
        mem: 0x0,
        out: ("fa0", 0x8000000000000000),
    },
    // ffint.s.l $fa0, $fa1
    Case {
        name: "ffint_s_l_reads_its_source",
        code: "20181d01",
        regs: &[("fa1", 0x10000000000)],
        mem: 0x0,
        out: ("fa0", 0x53800000),
    },
];

const PPC_CASES: &[Case] = &[
    // lwbrx 3, 0, 4
    Case {
        name: "lwbrx_reverses_little_endian_data",
        code: "2c24607c",
        regs: &[("r4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x88776655),
    },
    // lhbrx 3, 0, 4
    Case {
        name: "lhbrx_reverses_little_endian_data",
        code: "2c26607c",
        regs: &[("r4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x8877),
    },
    // 1: ldarx 3, 0, 4; addi 3, 3, 1; stdcx. 3, 0, 4; bne- 1b; ld 3, 0(4)
    Case {
        name: "ldarx_stdcx_loop_stores_once",
        code: "a820607c01006338ad21607cf4ffc240000064e8",
        regs: &[("r4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x1122334455667789),
    },
    // 1: lwarx 3, 0, 4; addi 3, 3, 1; stwcx. 3, 0, 4; bne- 1b; ld 3, 0(4)
    Case {
        name: "lwarx_stwcx_loop_stores_once",
        code: "2820607c010063382d21607cf4ffc240000064e8",
        regs: &[("r4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x1122334455667789),
    },
    // lwarx 5, 0, 4; stwcx. 5, 0, 4; stwcx. 3, 0, 4; mfcr 5; rlwinm 5, 5, 4, 28, 31; lwz 3, 0(4); sldi 5, 5, 32; or 3, 3, 5
    Case {
        name: "stwcx_without_a_reservation_fails",
        code: "2820a07c2d21a07c2d21607c2600a07c3e27a55400006480c607a578782b637c",
        regs: &[("r3", 0x9), ("r4", 0x8000)],
        mem: 0x5,
        out: ("r3", 0x5),
    },
    // li 5, 0; mtxer 5; addic 3, 3, 1; mfxer 3; rlwinm 3, 3, 0, 0, 2
    Case {
        name: "mfxer_returns_the_carry",
        code: "0000a038a603a17c01006330a602617c04006354",
        regs: &[("r3", 0xffffffffffffffff)],
        mem: 0x0,
        out: ("r3", 0x20000000),
    },
    // mtxer 3; li 3, 0; addze 3, 3
    Case {
        name: "mtxer_sets_the_carry",
        code: "a603617c000060389401637c",
        regs: &[("r3", 0x20000000)],
        mem: 0x0,
        out: ("r3", 0x1),
    },
    // li 5, 0; mtcrf 255, 5; mtfsb1 3; fmr. 1, 2; mfcr 3; rlwinm 3, 3, 8, 28, 31; andi. 3, 3, 1
    Case {
        name: "record_form_copies_ox_to_cr1",
        code: "0000a03820f1af7c4c0060fc911020fc2600607c3e47635401006370",
        regs: &[],
        mem: 0x0,
        out: ("r3", 0x1),
    },
    // li 5, 0; mtcrf 255, 5; mtfsb1 3; fmr. 1, 2; mfcr 3; rlwinm 3, 3, 16, 28, 31
    Case {
        name: "record_form_leaves_cr3",
        code: "0000a03820f1af7c4c0060fc911020fc2600607c3e876354",
        regs: &[],
        mem: 0x0,
        out: ("r3", 0x0),
    },
    // fmadds 1, 2, 3, 4
    Case {
        name: "fmadds_rounds_a_double_sum_once_to_single",
        code: "fa2022ec",
        regs: &[
            ("f2", 0x3e10000000000000),
            ("f3", 0x3e10000000000000),
            ("f4", 0x3ff0000010000000),
        ],
        mem: 0x0,
        out: ("f1", 0x3ff0000020000000),
    },
    // fmsub. 1, 2, 3, 4
    Case {
        name: "fmsub_record_form_is_a_fused_double",
        code: "f92022fc",
        regs: &[
            ("f2", 0x3ff0000000400000),
            ("f3", 0x3fefffffff800000),
            ("f4", 0x3ff0000000000000),
        ],
        mem: 0x0,
        out: ("f1", 0xbc30000000000000),
    },
    // fctid 1, 2
    Case {
        name: "fctid_rounds_to_nearest_even",
        code: "5c1620fc",
        regs: &[("f2", 0xbff8000000000000)],
        mem: 0x0,
        out: ("f1", 0xfffffffffffffffe),
    },
    // fctid 1, 2
    Case {
        name: "fctid_rounds_up_when_fpscr_says_so",
        code: "5c1620fc",
        regs: &[("fp_rn0", 0x1), ("f2", 0x3ff4000000000000)],
        mem: 0x0,
        out: ("f1", 0x2),
    },
    // fmsub. 1, 2, 3, 4
    Case {
        name: "fmsub_leaves_the_sign_of_a_nan_addend",
        code: "f92022fc",
        regs: &[
            ("f2", 0x3ff0000000000000),
            ("f3", 0x3ff0000000000000),
            ("f4", 0x7ff8000000000001),
        ],
        mem: 0x0,
        out: ("f1", 0x7ff8000000000001),
    },
];

const MIPS_CASES: &[Case] = &[
    // clz $2, $4
    Case {
        name: "clz_counts_the_low_word",
        code: "70821020",
        regs: &[("a0", 0x1)],
        mem: 0x0,
        out: ("v0", 0x1f),
    },
    // clo $2, $4
    Case {
        name: "clo_counts_the_low_word",
        code: "70821021",
        regs: &[("a0", 0xfffffffff0000000)],
        mem: 0x0,
        out: ("v0", 0x4),
    },
    // drotrv $2, $4, $5
    Case {
        name: "drotrv_rotates_the_doubleword",
        code: "00a41056",
        regs: &[("a0", 0x8122334455667788), ("a1", 0x8)],
        mem: 0x0,
        out: ("v0", 0x8881223344556677),
    },
    // dmtc1 $4, $f0; dmtc1 $5, $f2; c.lt.d $fcc3, $f0, $f2; c.lt.d $fcc0, $f2, $f0; li $2, 1; bc1t $fcc3, 1f; nop; li $2, 0; 1: nop
    Case {
        name: "compares_keep_their_own_condition",
        code: "44a4000044a510004622033c4620103c24020001450d0002000000002402000000000000",
        regs: &[("a0", 0x3ff0000000000000), ("a1", 0x4000000000000000)],
        mem: 0x0,
        out: ("v0", 0x1),
    },
    // dmtc1 $4, $f0; dmtc1 $5, $f2; c.lt.d $fcc3, $f0, $f2; c.lt.d $fcc0, $f2, $f0; li $2, 0; li $3, 1; movt $2, $3, $fcc3
    Case {
        name: "movt_reads_the_named_condition",
        code: "44a4000044a510004622033c4620103c2402000024030001006d1001",
        regs: &[("a0", 0x3ff0000000000000), ("a1", 0x4000000000000000)],
        mem: 0x0,
        out: ("v0", 0x1),
    },
    // dmtc1 $4, $f0; dmtc1 $5, $f2; c.lt.d $fcc7, $f0, $f2; c.lt.d $fcc1, $f0, $f2; c.lt.d $fcc7, $f2, $f0; li $2, 0; li $3, 1; movt $2, $3, $fcc1; movt $2, $0, $fcc7
    Case {
        name: "a_false_compare_clears_only_its_condition",
        code: "44a4000044a510004622073c4622013c4620173c240200002403000100651001001d1001",
        regs: &[("a0", 0x3ff0000000000000), ("a1", 0x4000000000000000)],
        mem: 0x0,
        out: ("v0", 0x1),
    },
    // dmtc1 $4, $f0; c.ueq.d $f0, $f0; li $2, 0; li $3, 1; movt $2, $3, $fcc0
    Case {
        name: "c_ueq_is_true_for_a_nan",
        code: "44a4000046200033240200002403000100611001",
        regs: &[("a0", 0x7ff7ffffffffffff)],
        mem: 0x0,
        out: ("v0", 0x1),
    },
    // round.w.d $f0, $f12
    Case {
        name: "round_takes_the_even_neighbour",
        code: "4620600c",
        regs: &[("f12", 0x4004000000000000)],
        mem: 0x0,
        out: ("f0", 0x2),
    },
    // cvt.l.d $f0, $f12
    Case {
        name: "cvt_rounds_up_when_fcsr_says_so",
        code: "46206025",
        regs: &[("fcsr", 0x2), ("f12", 0x3ff4000000000000)],
        mem: 0x0,
        out: ("f0", 0x2),
    },
    // trunc.w.d $f0, $f12
    Case {
        name: "trunc_w_of_a_nan_is_the_maximum",
        code: "4620600d",
        regs: &[("f12", 0x7ff7ffffffffffff)],
        mem: 0x0,
        out: ("f0", 0x7fffffff),
    },
    // trunc.w.d $f0, $f12
    Case {
        name: "trunc_w_below_the_range_is_the_maximum",
        code: "4620600d",
        regs: &[("f12", 0xfe37e43c8800759c)],
        mem: 0x0,
        out: ("f0", 0x7fffffff),
    },
    // trunc.l.s $f0, $f12
    Case {
        name: "trunc_l_s_writes_64_bits",
        code: "46006009",
        regs: &[("f12", 0x53800000)],
        mem: 0x0,
        out: ("f0", 0x10000000000),
    },
];

const MIPS_R6_CASES: &[Case] = &[
    // trunc.w.d $f0, $f12
    Case {
        name: "trunc_w_of_a_nan_is_zero",
        code: "4620600d",
        regs: &[("f12", 0x7ff8000000000000)],
        mem: 0x0,
        out: ("f0", 0x0),
    },
    // trunc.w.d $f0, $f12
    Case {
        name: "trunc_w_below_the_range_is_the_minimum",
        code: "4620600d",
        regs: &[("f12", 0xfe37e43c8800759c)],
        mem: 0x0,
        out: ("f0", 0x80000000),
    },
];

const HEXAGON_CASES: &[Case] = &[
    // r0 = memw(r1++#4:circ(m0)): the buffer is [cs0, cs0 + length), wherever it starts
    Case {
        name: "circular_increment_wraps_at_the_end_of_the_cs0_buffer",
        code: "20c08199",
        regs: &[("r1", 0x8020), ("m0", 32), ("cs0", 0x8004)],
        mem: 0x0,
        out: ("r1", 0x8004),
    },
    // r1:0 = memd(r2++#-8:circ(m0))
    Case {
        name: "circular_decrement_wraps_below_cs0",
        code: "e0c1c299",
        regs: &[("r2", 0x8008), ("m0", 32), ("cs0", 0x8004)],
        mem: 0x0,
        out: ("r2", 0x8020),
    },
    // r0 = memw(r1++I:circ(m1)) with I = -2 words, against cs1
    Case {
        name: "circular_i_increment_is_signed_scaled_and_uses_cs1",
        code: "00e28199",
        regs: &[
            ("r1", 0x8008),
            ("m1", 0xf0fc0020),
            ("cs0", 0x8100),
            ("cs1", 0x8004),
        ],
        mem: 0x0,
        out: ("r1", 0x8020),
    },
    // memh(r1++I:circ(m1)) = r2 with I = 200 halfwords: I has more than seven bits
    Case {
        name: "circular_i_increment_keeps_its_high_bits",
        code: "02e241a9",
        regs: &[
            ("r1", 0x8100),
            ("m1", 0x10900400),
            ("cs1", 0x8000),
            ("r2", 0x1234),
        ],
        mem: 0x0,
        out: ("r1", 0x8290),
    },
    // r0 = memw(r1++#4:circ(m0)) with K = 3: the buffer is 32-byte aligned and CS is unused
    Case {
        name: "circular_increment_with_a_k_field_ignores_cs",
        code: "20c08199",
        regs: &[("r1", 0x8054), ("m0", 0x03000018), ("cs0", 0x8004)],
        mem: 0x0,
        out: ("r1", 0x8040),
    },
    // r1:0 = vmpyweh(r3:2,r5:4):<<1:rnd:sat
    Case {
        name: "vmpyweh_scales_rounds_and_saturates",
        code: "a0c4a2e8",
        regs: &[("R3R2", 0x4000000080000000), ("R5R4", 0x400000008000)],
        mem: 0x0,
        out: ("R1R0", 0x200000007fffffff),
    },
    // r0 = cmpy(r2,r4*):<<1:rnd:sat
    Case {
        name: "cmpy_conjugates_after_widening",
        code: "c0c4e2ed",
        regs: &[("R2", 0x20004000), ("R4", 0x40004000)],
        mem: 0x0,
        out: ("R0", 0xf0003000),
    },
    // r1:0 = vaddub(r3:2,r5:4):sat
    Case {
        name: "vaddub_saturates_each_byte",
        code: "20c402d3",
        regs: &[("R3R2", 0xff7f0100000000), ("R5R4", 0x101ff0100000001)],
        mem: 0x0,
        out: ("R1R0", 0x1ffff0200000001),
    },
    // r0 = vsathub(r3:2)
    Case {
        name: "vsathub_takes_signed_halfwords",
        code: "00c00288",
        regs: &[("R3R2", 0xffff010000ff0001)],
        mem: 0x0,
        out: ("R0", 0xffff01),
    },
    // r1:0 = vmux(p0,r3:2,r5:4)
    Case {
        name: "vmux_picks_a_byte_a_bit",
        code: "00c402d1",
        regs: &[
            ("P0", 0xf),
            ("R3R2", 0x1111111111111111),
            ("R5R4", 0x2222222222222222),
        ],
        mem: 0x0,
        out: ("R1R0", 0x2222222211111111),
    },
    // p0 = vcmph.gt(r3:2,r5:4)
    Case {
        name: "vcmph_sets_two_bits_a_halfword",
        code: "80c402d2",
        regs: &[("R3R2", 0x1ffff00007fff), ("R5R4", 0x8000)],
        mem: 0x0,
        out: ("P0", 0xc3),
    },
    // r1:0 = interleave(r3:2)
    Case {
        name: "interleave_puts_the_high_word_on_odd_bits",
        code: "a0c0c280",
        regs: &[("R3R2", 0xffffffff00000000)],
        mem: 0x0,
        out: ("R1R0", 0xaaaaaaaaaaaaaaaa),
    },
    // r1:0 = pmpyw(r2,r4)
    Case {
        name: "pmpyw_has_no_carries",
        code: "e0c442e5",
        regs: &[("R2", 0xffffffff), ("R4", 0x3)],
        mem: 0x0,
        out: ("R1R0", 0x100000001),
    },
    // r1:0 = vrmaxh(r3:2,r4)
    Case {
        name: "vrmaxh_keeps_the_first_address",
        code: "24c022cb",
        regs: &[
            ("R1R0", 0x123400000000ffff),
            ("R3R2", 0x500090009fffe),
            ("R4", 0x100),
        ],
        mem: 0x0,
        out: ("R1R0", 0x10200000009),
    },
    // r0 = clb(r2)
    Case {
        name: "clb_counts_ones",
        code: "80c0028c",
        regs: &[("R2", 0xfffffff0)],
        mem: 0x0,
        out: ("R0", 0x1c),
    },
    // r1:0 = brev(r3:2)
    Case {
        name: "brev_reverses_a_pair",
        code: "c0c0c280",
        regs: &[("R3R2", 0x1)],
        mem: 0x0,
        out: ("R1R0", 0x8000000000000000),
    },
    // r1:0 = vcrotate(r3:2,r4)
    Case {
        name: "vcrotate_multiplies_by_i",
        code: "00c4c2c3",
        regs: &[("R3R2", 0x4000300020001), ("R4", 0x6)],
        mem: 0x0,
        out: ("R1R0", 0xfffd00040001fffe),
    },
    // r0 = cround(r2,#2)
    Case {
        name: "cround_goes_to_even",
        code: "00c2e28c",
        regs: &[("R2", 0xa)],
        mem: 0x0,
        out: ("R0", 0x2),
    },
    // r0 = mpy(r2.l,r4.l):rnd
    Case {
        name: "mpy_rnd_keeps_the_low_half",
        code: "00c422ec",
        regs: &[("R2", 0x3), ("R4", 0x5)],
        mem: 0x0,
        out: ("R0", 0x800f),
    },
    // r0 = extract(r2,#8,#4)
    Case {
        name: "extract_extends_the_sign",
        code: "80c8828d",
        regs: &[("R2", 0xff0)],
        mem: 0x0,
        out: ("R0", 0xffffffff),
    },
    // r1:0 = packhl(r2,r4)
    Case {
        name: "packhl_interleaves_halfwords",
        code: "00c482f5",
        regs: &[("R2", 0x11112222), ("R4", 0x33334444)],
        mem: 0x0,
        out: ("R1R0", 0x1111333322224444),
    },
    // r0 = p1
    Case {
        name: "p1_is_the_second_byte_of_p3_0",
        code: "00c04189",
        regs: &[("P3P0", 0x44332211)],
        mem: 0x0,
        out: ("R0", 0x22),
    },
    // r0 = convert_sf2w(r2)
    Case {
        name: "convert_sf2w_rounds_to_nearest",
        code: "00c0828b",
        regs: &[("R2", 0x40600000)],
        mem: 0x0,
        out: ("R0", 0x4),
    },
    // r0 = convert_sf2uw(r2)
    Case {
        name: "convert_sf2uw_of_a_nan_is_all_ones",
        code: "00c0628b",
        regs: &[("R2", 0x7fc00000)],
        mem: 0x0,
        out: ("R0", 0xffffffff),
    },
];

/// AltiVec, VSX and the instructions of ISA 2.05 to 3.0. A row puts its operands in v2 to v5.
const PPC_VECTOR_CASES: &[Case] = &[
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; mtvsrdd 36, 8, 9; vperm 5, 2, 3, 4; mfvsrd 3, 37
    Case {
        name: "vperm_numbers_bytes_from_the_left",
        code: "672b447c673b667c674b887c2b19a2106700a37c",
        regs: &[
            ("r4", 0x11223344556677),
            ("r5", 0x8899aabbccddeeff),
            ("r6", 0x1011121314151617),
            ("r7", 0x18191a1b1c1d1e1f),
            ("r8", 0x1f100f07180801),
            ("r9", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x1f10ff77188811),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vadduhm 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vadduhm_drops_each_carry",
        code: "672b447c673b667c4018a2106700a37c",
        regs: &[
            ("r4", 0xffff000180007fff),
            ("r5", 0x0),
            ("r6", 0x1000180000001),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x200008000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vaddubs 5, 2, 3; mfvsrld 3, 37
    Case {
        name: "vaddubs_saturates_each_byte",
        code: "672b447c673b667c001aa2106702a37c",
        regs: &[
            ("r4", 0x0),
            ("r5", 0xf001807fff000102),
            ("r6", 0x0),
            ("r7", 0x2001807f01000304),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xff02fffeff000406),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vpkswss 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vpkswss_packs_the_first_operand_left",
        code: "672b447c673b667cce19a2106700a37c",
        regs: &[
            ("r4", 0x1000000000002),
            ("r5", 0xffff7ffffffffffe),
            ("r6", 0x0),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x7fff00028000fffe),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vmulesh 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vmulesh_takes_the_left_halves",
        code: "672b447c673b667c481ba2106700a37c",
        regs: &[
            ("r4", 0xffff000200030004),
            ("r5", 0x0),
            ("r6", 0x5000600070008),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xfffffffb00000015),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vsrah 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vsrah_counts_in_each_lane",
        code: "672b447c673b667c441ba2106700a37c",
        regs: &[
            ("r4", 0x8000800080007fff),
            ("r5", 0x0),
            ("r6", 0x1000f00100013),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xc000ffff80000fff),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vcmpequw. 5, 2, 3; mfocrf 3, 2
    Case {
        name: "vcmpequw_record_sets_all_and_none",
        code: "672b447c673b667c861ca2102620707c",
        regs: &[("r4", 0x1), ("r5", 0x2), ("r6", 0x1), ("r7", 0x2)],
        mem: 0x1122334455667788,
        out: ("r3", 0x80),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vcmpequw. 5, 2, 3; mfocrf 3, 2
    Case {
        name: "vcmpequw_record_of_some_is_zero",
        code: "672b447c673b667c861ca2102620707c",
        regs: &[("r4", 0x1), ("r5", 0x2), ("r6", 0x1), ("r7", 0x3)],
        mem: 0x1122334455667788,
        out: ("r3", 0x0),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vclzw 5, 2; vpopcntw 5, 5; mfvsrd 3, 37
    Case {
        name: "vclzw_and_vpopcntw",
        code: "672b447c673b667c8217a010832fa0106700a37c",
        regs: &[
            ("r4", 0xff000000000000),
            ("r5", 0x0),
            ("r6", 0x0),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x100000001),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; vbpermq 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vbpermq_gathers_bits",
        code: "672b447c673b667c4c1da2106700a37c",
        regs: &[
            ("r4", 0x8000000000000000),
            ("r5", 0x1),
            ("r6", 0x7f010203040506),
            ("r7", 0x80ff000000000000),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xc03f),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; mtvsrdd 36, 8, 9; vmaddfp 5, 2, 3, 4; mfvsrd 3, 37
    Case {
        name: "vmaddfp_rounds_once",
        code: "672b447c673b667c674b887cee20a2106700a37c",
        regs: &[
            ("r4", 0x3f8000013f800000),
            ("r5", 0x0),
            ("r6", 0x3f80000140000000),
            ("r7", 0x0),
            ("r8", 0xbf8000023f800000),
            ("r9", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x2880000040400000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; xsadddp 37, 34, 35; mfvsrd 3, 37
    Case {
        name: "xsadddp_adds_the_left_doublewords",
        code: "672b447c673b667c0719a2f06700a37c",
        regs: &[
            ("r4", 0x3ff0000000000000),
            ("r5", 0x0),
            ("r6", 0x4000000000000000),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x4008000000000000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; mtvsrdd 37, 8, 9; xsmaddadp 37, 34, 35; mfvsrd 3, 37
    Case {
        name: "xsmaddadp_adds_the_target",
        code: "672b447c673b667c674ba87c0f19a2f06700a37c",
        regs: &[
            ("r4", 0x4000000000000000),
            ("r5", 0x0),
            ("r6", 0x4008000000000000),
            ("r7", 0x0),
            ("r8", 0x3ff0000000000000),
            ("r9", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x401c000000000000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; mtvsrdd 37, 8, 9; xsmaddmdp 37, 34, 35; mfvsrd 3, 37
    Case {
        name: "xsmaddmdp_multiplies_by_the_target",
        code: "672b447c673b667c674ba87c4f19a2f06700a37c",
        regs: &[
            ("r4", 0x4000000000000000),
            ("r5", 0x0),
            ("r6", 0x4008000000000000),
            ("r7", 0x0),
            ("r8", 0x3ff0000000000000),
            ("r9", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x4014000000000000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; xsmaxdp 37, 34, 35; mfvsrd 3, 37
    Case {
        name: "xsmaxdp_prefers_a_number_to_a_quiet_nan",
        code: "672b447c673b667c071da2f06700a37c",
        regs: &[
            ("r4", 0x7ff8000000000000),
            ("r5", 0x0),
            ("r6", 0x3ff0000000000000),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x3ff0000000000000),
    },
    // mtvsrdd 34, 4, 5; xsrdpi 37, 34; mfvsrd 3, 37
    Case {
        name: "xsrdpi_rounds_a_half_away_from_zero",
        code: "672b447c2711a0f06700a37c",
        regs: &[("r4", 0xc004000000000000), ("r5", 0x0)],
        mem: 0x1122334455667788,
        out: ("r3", 0xc008000000000000),
    },
    // mtvsrdd 34, 4, 5; xscvdpuxds 37, 34; mfvsrd 3, 37
    Case {
        name: "xscvdpuxds_keeps_the_upper_half_of_the_range",
        code: "672b447c2315a0f06700a37c",
        regs: &[("r4", 0x43e8000000000000), ("r5", 0x0)],
        mem: 0x1122334455667788,
        out: ("r3", 0xc000000000000000),
    },
    // mtvsrdd 34, 4, 5; xvcvspsxws 37, 34; mfvsrd 3, 37
    Case {
        name: "xvcvspsxws_saturates",
        code: "672b447c6312a0f06700a37c",
        regs: &[("r4", 0x4f000000ffc00000), ("r5", 0x0)],
        mem: 0x1122334455667788,
        out: ("r3", 0x7fffffff80000000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; xvcmpgtsp 37, 34, 35; mfvsrd 3, 37
    Case {
        name: "xvcmpgtsp_gives_masks",
        code: "672b447c673b667c5f1aa2f06700a37c",
        regs: &[
            ("r4", 0x400000007fc00000),
            ("r5", 0x0),
            ("r6", 0x3f8000003f800000),
            ("r7", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xffffffff00000000),
    },
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; xxpermdi 37, 34, 35, 2; mfvsrld 3, 37
    Case {
        name: "xxpermdi_takes_right_and_left",
        code: "672b447c673b667c571aa2f06702a37c",
        regs: &[("r4", 0x1), ("r5", 0x2), ("r6", 0x3), ("r7", 0x4)],
        mem: 0x1122334455667788,
        out: ("r3", 0x3),
    },
    // mtvsrdd 34, 4, 5; xxspltw 37, 34, 1; mfvsrd 3, 37
    Case {
        name: "xxspltw_numbers_words_from_the_left",
        code: "672b447c9312a1f06700a37c",
        regs: &[("r4", 0x11223344556677), ("r5", 0x8899aabbccddeeff)],
        mem: 0x1122334455667788,
        out: ("r3", 0x4455667744556677),
    },
    // mtvsrdd 34, 4, 5; xxbrd 37, 34; mfvsrd 3, 37
    Case {
        name: "xxbrd_reverses_bytes",
        code: "672b447c6f17b7f06700a37c",
        regs: &[("r4", 0x11223344556677), ("r5", 0x8899aabbccddeeff)],
        mem: 0x1122334455667788,
        out: ("r3", 0x7766554433221100),
    },
    // li 4, 0; lis 5, 0; ori 5, 5, 0x8000; lxvw4x 37, 0, 5; mfvsrd 3, 37
    Case {
        name: "lxvw4x_puts_the_first_word_left",
        code: "000080380000a03c0080a560192ea07c6700a37c",
        regs: &[],
        mem: 0x1122334455667788,
        out: ("r3", 0x5566778811223344),
    },
    // mtvsrdd 34, 4, 5; stxvw4x 34, 0, 8; ld 3, 0(8)
    Case {
        name: "stxvw4x_stores_the_left_word_first",
        code: "672b447c1947407c000068e8",
        regs: &[
            ("r4", 0x11223344556677),
            ("r5", 0x8899aabbccddeeff),
            ("r8", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x4455667700112233),
    },
    // mtvsrdd 34, 4, 5; stxsdx 34, 0, 8; ld 3, 0(8)
    Case {
        name: "stxsdx_stores_the_left_doubleword",
        code: "672b447c9945407c000068e8",
        regs: &[
            ("r4", 0x11223344556677),
            ("r5", 0x8899aabbccddeeff),
            ("r8", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x11223344556677),
    },
    // divweu 3, 4, 5
    Case {
        name: "divweu_shifts_the_dividend",
        code: "162b647c",
        regs: &[("r4", 0x1), ("r5", 0x3)],
        mem: 0x1122334455667788,
        out: ("r3", 0x55555555),
    },
    // divde 3, 4, 5
    Case {
        name: "divde_shifts_the_dividend",
        code: "522b647c",
        regs: &[("r4", 0xffffffffffffffff), ("r5", 0x4)],
        mem: 0x1122334455667788,
        out: ("r3", 0xc000000000000000),
    },
    // popcntb 3, 4
    Case {
        name: "popcntb_counts_each_byte",
        code: "f400837c",
        regs: &[("r4", 0xff017f0080000003)],
        mem: 0x1122334455667788,
        out: ("r3", 0x801070001000002),
    },
    // prtyw 3, 4
    Case {
        name: "prtyw_uses_the_low_bit_of_each_byte",
        code: "3401837c",
        regs: &[("r4", 0x101010001000100)],
        mem: 0x1122334455667788,
        out: ("r3", 0x100000000),
    },
    // cmpb 3, 4, 5
    Case {
        name: "cmpb_marks_equal_bytes",
        code: "f82b837c",
        regs: &[("r4", 0x1122334455667788), ("r5", 0x1100330055007700)],
        mem: 0x1122334455667788,
        out: ("r3", 0xff00ff00ff00ff00),
    },
    // bpermd 3, 4, 5
    Case {
        name: "bpermd_numbers_bits_from_the_left",
        code: "f829837c",
        regs: &[("r4", 0x3f0140ff000208), ("r5", 0xa000000000000001)],
        mem: 0x1122334455667788,
        out: ("r3", 0xc6),
    },
    // cnttzw 3, 4
    Case {
        name: "cnttzw_looks_at_a_word",
        code: "3404837c",
        regs: &[("r4", 0x100000000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x20),
    },
    // addg6s 3, 4, 5
    Case {
        name: "addg6s_marks_digits_that_do_not_carry",
        code: "9428647c",
        regs: &[("r4", 0x19), ("r5", 0x9)],
        mem: 0x1122334455667788,
        out: ("r3", 0x6666666666666660),
    },
    // ldbrx 3, 0, 4
    Case {
        name: "ldbrx_reverses_a_doubleword",
        code: "2824607c",
        regs: &[("r4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x8877665544332211),
    },
    // lbarx 3, 4, 5; mr 3, 4
    Case {
        name: "lbarx_leaves_the_base_register",
        code: "6828647c7823837c",
        regs: &[("r4", 0x7ff8), ("r5", 0x8)],
        mem: 0x1122334455667788,
        out: ("r3", 0x7ff8),
    },
    // stbcx. 4, 0, 5; ld 3, 0(5)
    Case {
        name: "stbcx_without_a_reservation_stores_nothing",
        code: "6d2d807c000065e8",
        regs: &[("r4", 0x0), ("r5", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x1122334455667788),
    },
    // sradi. 4, 4, 1; mfocrf 3, 128
    Case {
        name: "sradi_record_sets_cr0",
        code: "750e847c2600787c",
        regs: &[("r4", 0x2)],
        mem: 0x1122334455667788,
        out: ("r3", 0x40000000),
    },
    // cmpdi 7, 4, 5; cmpdi 0, 4, 0; setb 3, 7
    Case {
        name: "setb_reads_the_field_it_names",
        code: "0500a42f0000242c00017c7c",
        regs: &[("r4", 0x2)],
        mem: 0x1122334455667788,
        out: ("r3", 0xffffffffffffffff),
    },
    // xscvdpspn 0, 1; mffprwz 3, 0
    Case {
        name: "xscvdpspn_copies_the_word_that_mffprwz_reads",
        code: "2c0c00f0e600037c",
        regs: &[("f1", 0x3ff8000000000000)],
        mem: 0x1122334455667788,
        out: ("r3", 0x3fc00000),
    },
    // frin 1, 2
    Case {
        name: "frin_rounds_a_half_away_from_zero",
        code: "101320fc",
        regs: &[("f2", 0x4004000000000000)],
        mem: 0x1122334455667788,
        out: ("f1", 0x4008000000000000),
    },
    // friz 1, 2
    Case {
        name: "friz_gives_a_float",
        code: "501320fc",
        regs: &[("f2", 0xc004000000000000)],
        mem: 0x1122334455667788,
        out: ("f1", 0xc000000000000000),
    },
    // fctiduz 1, 2
    Case {
        name: "fctiduz_keeps_the_upper_half_of_the_range",
        code: "5e1720fc",
        regs: &[("f2", 0x43e8000000000000)],
        mem: 0x1122334455667788,
        out: ("f1", 0xc000000000000000),
    },
    // fcfidu 1, 2
    Case {
        name: "fcfidu_reads_an_unsigned_doubleword",
        code: "9c1720fc",
        regs: &[("f2", 0xffffffffffffffff)],
        mem: 0x1122334455667788,
        out: ("f1", 0x43f0000000000000),
    },
    // vrldmi's fields are bytes of each doubleword of the second operand: mask begin, mask end,
    // rotate count. The other bits are ignored. QEMU is no reference for it (see
    // qemu_differential/cases/ppc64le.txt).
    // mtvsrdd 34, 4, 5; mtvsrdd 35, 6, 7; mtvsrdd 37, 8, 9; vrldmi 5, 2, 3; mfvsrd 3, 37
    Case {
        name: "vrldmi_inserts_a_rotated_field",
        code: "672b447c673b667c674ba87cc518a2106700a37c",
        regs: &[
            ("r4", 0x123456789abcdef),
            ("r5", 0xfedcba9876543210),
            ("r6", 0xffffffffffc8d7cc),
            ("r7", 0x380704),
            ("r8", 0x1111111111111111),
            ("r9", 0x2222222222222222),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0x1156781111111111),
    },
    // the same, reading the low doubleword (mfvsrld 3, 37), whose mask wraps from bit 56 to 7
    Case {
        name: "vrldmi_mask_wraps_and_keeps_the_bits_outside_it",
        code: "672b447c673b667c674ba87cc518a2106702a37c",
        regs: &[
            ("r4", 0x123456789abcdef),
            ("r5", 0xfedcba9876543210),
            ("r6", 0xffffffffffc8d7cc),
            ("r7", 0x380704),
            ("r8", 0x1111111111111111),
            ("r9", 0x2222222222222222),
        ],
        mem: 0x1122334455667788,
        out: ("r3", 0xed2222222222220f),
    },
];

/// LSX, LASX and the scalar instructions `apply_loongarch_vector_operations.py` corrects.
const LOONG_VECTOR_CASES: &[Case] = &[
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vsadd.b $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vsadd_b_saturates_each_byte",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72450c4670a4f0ef72",
        regs: &[
            ("a0", 0x7f807f8001ff10f0),
            ("a1", 0x0),
            ("a2", 0x17f80ff01ff2020),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x7fffff8002fe3010),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vmuh.hu $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vmuh_hu_keeps_the_upper_halves",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72458c8870a4f0ef72",
        regs: &[
            ("a0", 0xffff800000020010),
            ("a1", 0x0),
            ("a2", 0xffff000280001000),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0xfffe000100010001),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vdiv.w $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vdiv_w_wraps_and_gives_zero_for_zero",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72450ce170a4f0ef72",
        regs: &[
            ("a0", 0x80000000fffffff9),
            ("a1", 0x0),
            ("a2", 0xffffffff00000002),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x80000000fffffffd),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vmod.du $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vmod_du_by_zero_is_zero",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72458ce770a4f0ef72",
        regs: &[("a0", 0x7), ("a1", 0x0), ("a2", 0x0), ("a3", 0x0)],
        mem: 0x1122334455667788,
        out: ("a0", 0x0),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vsrlrni.b.h $vr3, $vr2, 4; vpickve2gr.d $a0, $vr3, 0
    Case {
        name: "vsrlrni_b_h_rounds_and_keeps_the_old_half",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb724350447364f0ef72",
        regs: &[
            ("a0", 0x18001701000ff8),
            ("a1", 0x0),
            ("a2", 0x0),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x2011000),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vssran.bu.h $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vssran_bu_h_saturates_to_unsigned",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72458c0671a4f0ef72",
        regs: &[
            ("a0", 0x7fffffff010000ff),
            ("a1", 0x0),
            ("a2", 0x0),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0xff00ffff),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vpackev.h $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vpackev_h_takes_even_elements",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72458c1671a4f0ef72",
        regs: &[
            ("a0", 0x1111222233334444),
            ("a1", 0x0),
            ("a2", 0x5555666677778888),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x2222666644448888),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vshuf4i.w $vr5, $vr2, 0x1b; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vshuf4i_w_reverses_words",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72456c9873a4f0ef72",
        regs: &[
            ("a0", 0x1111111122222222),
            ("a1", 0x3333333344444444),
            ("a2", 0x0),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x4444444433333333),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vor.v $vr5, $vr3, $vr3; vfrstp.b $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vfrstp_b_places_the_first_negative_index",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72658c2671450c2b71a4f0ef72",
        regs: &[
            ("a0", 0x800000000000),
            ("a1", 0x0),
            ("a2", 0x2),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x50002),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vmskltz.h $vr5, $vr2; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vmskltz_h_packs_the_signs",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb7245449c72a4f0ef72",
        regs: &[
            ("a0", 0x8000000080000001),
            ("a1", 0xffff000000000000),
            ("a2", 0x0),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x8a),
    },
    // vldi $vr5, -3675; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vldi_mode_1_shifts_the_byte_up",
        code: "a534e273a4f0ef72",
        regs: &[],
        mem: 0x1122334455667788,
        out: ("a0", 0xa5000000a500),
    },
    // vldi $vr5, -912; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vldi_mode_12_is_a_double",
        code: "058ee373a4f0ef72",
        regs: &[],
        mem: 0x1122334455667788,
        out: ("a0", 0x3ff0000000000000),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vfmax.s $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vfmax_s_prefers_the_number",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72458c3c71a4f0ef72",
        regs: &[
            ("a0", 0x800000007fc00000),
            ("a1", 0x0),
            ("a2", 0x3fc00000),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x3fc00000),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vftintrne.w.s $vr5, $vr2; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vftintrne_w_s_rounds_half_to_even_and_saturates",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb7245509e72a4f0ef72",
        regs: &[
            ("a0", 0x4f32d05e40200000),
            ("a1", 0x0),
            ("a2", 0x0),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x7fffffff00000002),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vfcmp.cne.s $vr5, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vfcmp_cne_s_is_false_for_a_nan",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb72450c580ca4f0ef72",
        regs: &[
            ("a0", 0x3f8000007fc00000),
            ("a1", 0x0),
            ("a2", 0x400000003f800000),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0xffffffff00000000),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vinsgr2vr.d $vr2, $a1, 1; vinsgr2vr.d $vr3, $a2, 0; vinsgr2vr.d $vr3, $a3, 1; vfmadd.s $vr5, $vr2, $vr2, $vr3; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vfmadd_s_reads_the_fourth_register",
        code: "82f0eb72a2f4eb72c3f0eb72e3f4eb7245881109a4f0ef72",
        regs: &[
            ("a0", 0x4040000040000000),
            ("a1", 0x0),
            ("a2", 0x3f0000003f800000),
            ("a3", 0x0),
        ],
        mem: 0x1122334455667788,
        out: ("a0", 0x4118000040a00000),
    },
    // xvreplgr2vr.d $xr2, $a0; xvadd.d $xr5, $xr2, $xr2; xvpickve2gr.d $a0, $xr5, 3
    Case {
        name: "xvadd_d_reaches_the_upper_half",
        code: "820c9f7645880b74a4ecef76",
        regs: &[("a0", 0x21)],
        mem: 0x1122334455667788,
        out: ("a0", 0x42),
    },
    // xvinsgr2vr.d $xr2, $a0, 2; xvinsgr2vr.d $xr3, $a1, 2; xvilvl.d $xr5, $xr2, $xr3; xvpickve2gr.d $a0, $xr5, 3
    Case {
        name: "xvilvl_d_works_on_each_half",
        code: "82e8eb76a3e8eb76458c1b75a4ecef76",
        regs: &[("a0", 0x1234), ("a1", 0x5678)],
        mem: 0x1122334455667788,
        out: ("a0", 0x1234),
    },
    // xvinsgr2vr.d $xr2, $a0, 0; xvpermi.q $xr5, $xr2, 0x01; xvpickve2gr.d $a0, $xr5, 2
    Case {
        name: "xvpermi_q_swaps_the_halves",
        code: "82e0eb764504ec77a4e8ef76",
        regs: &[("a0", 0x1234)],
        mem: 0x1122334455667788,
        out: ("a0", 0x1234),
    },
    // vldrepl.w $vr5, $a4, 4; vpickve2gr.d $a0, $vr5, 0
    Case {
        name: "vldrepl_w_scales_its_offset",
        code: "05052030a4f0ef72",
        regs: &[("a4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("a0", 0x1122334411223344),
    },
    // vinsgr2vr.d $vr2, $a0, 0; vstelm.h $vr2, $a4, 2, 3; ld.d $a0, $a4, 0
    Case {
        name: "vstelm_h_stores_one_element",
        code: "82f0eb7202054c310401c028",
        regs: &[("a0", 0xabcd000000000000), ("a4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("a0", 0x11223344abcd7788),
    },
    // movgr2fr.w $fa1, $a0; movgr2fr.w $fa2, $a1; fmax.s $fa0, $fa1, $fa2; movfr2gr.s $a0, $fa0
    Case {
        name: "fmax_s_prefers_the_number",
        code: "81a41401a2a414012088080104b41401",
        regs: &[("a0", 0x3fc00000), ("a1", 0x7fc00000)],
        mem: 0x1122334455667788,
        out: ("a0", 0x3fc00000),
    },
    // movgr2fr.w $fa1, $a0; movgr2fr.w $fa2, $a1; fcmp.cne.s $fcc0, $fa1, $fa2; movcf2gr $a0, $fcc0
    Case {
        name: "fcmp_cne_s_is_false_for_a_nan",
        code: "81a41401a2a414012008180c04dc1401",
        regs: &[("a0", 0x3fc00000), ("a1", 0x7fc00000)],
        mem: 0x1122334455667788,
        out: ("a0", 0x0),
    },
    // movgr2fr.d $fa1, $a0; fclass.d $fa0, $fa1; movfr2gr.d $a0, $fa0
    Case {
        name: "fclass_d_of_a_negative_subnormal",
        code: "81a814012038140104b81401",
        regs: &[("a0", 0x8000000000000001)],
        mem: 0x1122334455667788,
        out: ("a0", 0x10),
    },
    // movgr2fr.w $fa1, $a0; flogb.s $fa0, $fa1; movfr2gr.s $a0, $fa0
    Case {
        name: "flogb_s_of_a_subnormal",
        code: "81a414012024140104b41401",
        regs: &[("a0", 0x1)],
        mem: 0x1122334455667788,
        out: ("a0", 0xffffffffc3150000),
    },
    // ldle.d $a0, $a4, $a4
    Case {
        name: "ldle_d_loads_a_doubleword",
        code: "04a17b38",
        regs: &[("a0", 0x0), ("a4", 0x8000)],
        mem: 0x1122334455667788,
        out: ("a0", 0x1122334455667788),
    },
    // movgr2cf $fcc1, $a1; movcf2gr $a0, $fcc1
    Case {
        name: "movcf2gr_clears_the_other_bits",
        code: "a1d8140124dc1401",
        regs: &[("a0", 0xffff), ("a1", 0x1)],
        mem: 0x1122334455667788,
        out: ("a0", 0x1),
    },
];

/// `apply_s390x_operations.py`: storage, strings, digits, rounding and the vector facility.
const S390X_CASES: &[Case] = &[
    // popcnt %r2, %r3, 8
    Case {
        name: "popcnt_m3_counts_the_whole_register",
        code: "b9e18023",
        regs: &[("r3", 0xff00000000000001), ("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x9),
    },
    // mvc 1(7,%r6), 0(%r6); lg %r2, 0(%r6)
    Case {
        name: "mvc_repeats_a_byte_it_has_just_stored",
        code: "d20660016000e32060000004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x1111111111111111),
    },
    // mvc 3(5,%r6), 0(%r6); lg %r2, 0(%r6)
    Case {
        name: "mvc_with_a_gap_of_three_repeats_three_bytes",
        code: "d20460036000e32060000004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x1122331122331122),
    },
    // la %r1, 0(%r6); mvc 0(7,%r6), 1(%r1); lg %r2, 0(%r6)
    Case {
        name: "mvc_moves_seven_bytes_at_once_from_another_base",
        code: "41106000d20660001001e32060000004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x2233445566778888),
    },
    // xc 1(6,%r6), 1(%r6); lg %r2, 0(%r6)
    Case {
        name: "xc_of_a_field_with_itself_clears_it",
        code: "d70560016001e32060000004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x1100000000000088),
    },
    // mvc 8(6,%r6), 0(%r6); mvi 12(%r6), 0x54; clc 8(6,%r6), 0(%r6); ipm %r2; srl %r2, 28; llgfr %r2, %r2
    Case {
        name: "clc_orders_by_the_first_difference",
        code: "d205600860009254600cd50560086000b22200208820001cb9160022",
        regs: &[("r2", 0x0), ("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x1),
    },
    // mvcin 8(8,%r6), 7(%r6); lg %r2, 8(%r6)
    Case {
        name: "mvcin_reverses",
        code: "e80760086007e32060080004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x8877665544332211),
    },
    // mvc 8(8,%r6), 0(%r6); mvi 13(%r6), 0; lghi %r0, 0; la %r2, 8(%r6); lgr %r3, %r6; clst %r2, %r3; sgr %r2, %r6
    Case {
        name: "clst_stops_at_the_difference",
        code: "d207600860009200600da709000041206008b9040036b25d0023b9090026",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0xd),
    },
    // la %r2, 0(%r6); lghi %r3, 8; la %r4, 6(%r6); lghi %r5, 2; mvcle %r2, %r4, 0x40; lg %r2, 0(%r6)
    Case {
        name: "mvcle_pads",
        code: "41206000a739000841406006a7590002a8240040e32060000004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x7788404040404040),
    },
    // cvd %r3, 0(%r6); lg %r2, 0(%r6)
    Case {
        name: "cvd_writes_digits_and_a_sign",
        code: "4e306000e32060000004",
        regs: &[("r3", 0xffffffff80000000), ("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x2147483648d),
    },
    // unpk 8(8,%r6), 5(3,%r6); lg %r2, 8(%r6)
    Case {
        name: "unpk_extends_with_zero_digits",
        code: "f37260086005e32060080004",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0xf0f0f0f6f6f7f788),
    },
    // mvi 8(%r6), 0; mvi 9(%r6), 0; mvi 10(%r6), 0x5a; mvc 0(3,%r6), 8(%r6); mvi 2(%r6), 2; trt 1(2,%r6), 8(%r6); llgcr %r2, %r2
    Case {
        name: "trt_leaves_the_function_byte",
        code: "9200600892006009925a600ad2026000600892026002dd0160016008b9840022",
        regs: &[("r2", 0x0), ("r6", 0x8000)],
        mem: 0x0,
        out: ("r2", 0x5a),
    },
    // ldgr %f0, %r2; ldgr %f2, %r3; madbr %f0, %f2, %f2; lgdr %r2, %f0
    Case {
        name: "madbr_rounds_once",
        code: "b3c10002b3c10023b31e0022b3cd0020",
        regs: &[
            ("r2", 0xbff0000000000002),
            ("r3", 0x3ff0000000000001),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x3970000000000000),
    },
    // ldgr %f2, %r3; cgdbr %r2, 1, %f2
    Case {
        name: "cgdbr_method_1_rounds_ties_away",
        code: "b3c10023b3a91022",
        regs: &[("r3", 0xc004000000000000), ("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0xfffffffffffffffd),
    },
    // ldgr %f2, %r3; cgdbr %r2, 5, %f2; ipm %r2; srl %r2, 28; llgfr %r2, %r2
    Case {
        name: "cgdbr_code_3_for_what_does_not_fit",
        code: "b3c10023b3a95022b22200208820001cb9160022",
        regs: &[("r3", 0x43f0000000000000), ("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x3),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vaccb %v21, %v16, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vaccb_carries_out_of_each_byte",
        code: "e70230000862e71450000862e75010000ef1e72500003421",
        regs: &[
            ("r2", 0xff01807f00ff1080),
            ("r3", 0x0),
            ("r4", 0x1ff808000ff1080),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x101010000010001),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vavgb %v21, %v16, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vavgb_rounds_up",
        code: "e70230000862e71450000862e75010000ef2e72500003421",
        regs: &[
            ("r2", 0x180ff7f00000000),
            ("r3", 0x0),
            ("r4", 0x280007f00000000),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x280007f00000000),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vmhh %v21, %v16, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vmhh_keeps_the_upper_halves",
        code: "e70230000862e71450000862e75010001ea3e72500003421",
        regs: &[
            ("r2", 0x80007fff00020010),
            ("r3", 0x0),
            ("r4", 0x8000000280001000),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x40000000ffff0001),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vpkshs %v21, %v16, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vpkshs_saturates",
        code: "e70230000862e71450000862e75010101e97e72500003421",
        regs: &[
            ("r2", 0x7fff8000007fff80),
            ("r3", 0x80ff7f00010002),
            ("r4", 0x0),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x7f807f807f800102),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vlvgp %v18, %r7, %r8; vperm %v21, %v16, %v17, %v18; vlgvg %r2, %v21, 0
    Case {
        name: "vperm_reads_both_operands",
        code: "e70230000862e71450000862e72780000862e75010002f8ce72500003421",
        regs: &[
            ("r2", 0x1020304050607),
            ("r3", 0x8090a0b0c0d0e0f),
            ("r4", 0x1011121314151617),
            ("r5", 0x18191a1b1c1d1e1f),
            ("r7", 0x1f00100f3f201ee1),
            ("r8", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x1f00100f1f001e01),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vfenezbs %v21, %v16, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vfenezbs_stops_at_a_zero",
        code: "e70230000862e71450000862e75010300e81e72500003421",
        regs: &[
            ("r2", 0x4142430044454647),
            ("r3", 0x0),
            ("r4", 0x4142430055555555),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x3),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vlvgp %v18, %r7, %r8; vstrcb %v21, %v16, %v17, %v18, 0; vlgvg %r2, %v21, 0
    Case {
        name: "vstrcb_finds_a_digit",
        code: "e70230000862e71450000862e72780000862e75010002f8ae72500003421",
        regs: &[
            ("r2", 0x4142433544454647),
            ("r3", 0x0),
            ("r4", 0x3039000000000000),
            ("r5", 0x0),
            ("r7", 0xa0c0000000000000),
            ("r8", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x3),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vlvgp %v18, %r7, %r8; vstrsb %v21, %v16, %v17, %v18, 0; vlgvg %r2, %v21, 0
    Case {
        name: "vstrsb_finds_a_substring",
        code: "e70230000862e71450000862e72780000862e75010002f8be72500003421",
        regs: &[
            ("r2", 0x6162636465666768),
            ("r3", 0x0),
            ("r4", 0x6465660000000000),
            ("r5", 0x0),
            ("r7", 0x3),
            ("r8", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x3),
    },
    // mvc 8(8,%r6), 0(%r6); mvi 32(%r6), 0x99; mvc 33(7,%r6), 0(%r6); vlm %v17, %v19, 0(%r6); vlgvg %r2, %v19, 0
    Case {
        name: "vlm_loads_every_register",
        code: "d2076008600092996020d20660216000e71360000c36e72300003421",
        regs: &[("r6", 0x8000)],
        mem: 0x1122334455667788,
        out: ("r2", 0x9911223344556677),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vfmaxdb %v21, %v16, %v17, 0; vlgvg %r2, %v21, 0
    Case {
        name: "vfmaxdb_prefers_a_number_to_a_nan",
        code: "e70230000862e71450000862e75010003eefe72500003421",
        regs: &[
            ("r2", 0x7ff8000000000000),
            ("r3", 0x0),
            ("r4", 0xc000000000000000),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0xc000000000000000),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vfnmadb %v21, %v16, %v17, %v17; vlgvg %r2, %v21, 0
    Case {
        name: "vfnmadb_keeps_the_sign_of_a_nan",
        code: "e70230000862e71450000862e75013001f9fe72500003421",
        regs: &[
            ("r2", 0x7ff8000000000000),
            ("r3", 0x0),
            ("r4", 0x3ff0000000000000),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x7ff8000000000000),
    },
    // vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vlvgp %v18, %r7, %r8; vfmadb %v21, %v16, %v17, %v18; vlgvg %r2, %v21, 0
    Case {
        name: "vfmadb_passes_on_the_nan_of_the_third_operand",
        code: "e70230000862e71450000862e72780000862e75013002f8fe72500003421",
        regs: &[
            ("r2", 0x7ff8000000000001),
            ("r3", 0x0),
            ("r4", 0x7ff8000000000002),
            ("r5", 0x0),
            ("r7", 0x3ff0000000000000),
            ("r8", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x7ff8000000000002),
    },
    // lghi %r5, 0; vlvgp %v16, %r2, %r3; vlvgp %v17, %r4, %r5; vlr %v21, %v16; vgeg %v21, 0(%v17,%r6), 1; vlgvg %r2, %v21, 1
    Case {
        name: "vgeg_adds_the_index_element",
        code: "a7590000e70230000862e71450000862e75000000c56e75160001c12e72500013421",
        regs: &[
            ("r2", 0x0),
            ("r3", 0x0),
            ("r4", 0x9999),
            ("r5", 0x0),
            ("r6", 0x8000),
        ],
        mem: 0x1122334455667788,
        out: ("r2", 0x1122334455667788),
    },
];

/// ARM M-profile system registers, the exclusive monitor and VFP, as the Arm
/// ARM defines them (`apply_arm_mprofile_and_vfp.py`). Bytes from `llvm-mc`.
#[test]
fn arm_thumb_mprofile_and_vfp() {
    check(&THUMB);
}

/// `apply_arm_vfp_integer_conversions.py`.
#[test]
fn arm_vfp_to_integer_conversions() {
    check(&VCVT_V7M);
    check(&VCVT_V8M);
}

#[test]
fn arm_a32_load_exclusive_opens_the_monitor() {
    check(&A32);
}

/// A store-release-exclusive passes and clears the monitor as STREX does, and the
/// doubleword forms keep `Rt` at the lower address. Values from `qemu-arm` and
/// `qemu-armeb` 8.2.2.
#[test]
fn arm_store_release_exclusive() {
    check(&THUMB_STLEX);
    check(&A32_STLEX);
    check(&A32_BE_PAIR);
}

#[test]
fn riscv_min_max_and_nan_results() {
    check(&RV64_MINMAX);
}

const MIPS_FP_WORDS: Isa = Isa {
    cases: &[
        Case {
            name: "recip_divides_one",
            code: "46206015",
            regs: &[("f12", 0x4010000000000000)],
            mem: 0x0,
            out: ("f0", 0x3fd0000000000000),
        },
        Case {
            name: "rsqrt_divides_one",
            code: "46006016",
            regs: &[("f12", 0x40800000)],
            mem: 0x0,
            out: ("f0", 0x3f000000),
        },
        Case {
            name: "nmadd_negates_the_sum",
            code: "4dcd6030",
            regs: &[
                ("f12", 0x40000000),
                ("f13", 0x40400000),
                ("f14", 0x40a00000),
            ],
            mem: 0x0,
            out: ("f0", 0xc1300000),
        },
        Case {
            name: "ext_of_a_word_sign_extends",
            code: "7c82f800",
            regs: &[("a0", 0x80000000)],
            mem: 0x0,
            out: ("v0", 0xffffffff80000000),
        },
        Case {
            name: "wsbh_sign_extends",
            code: "7c0410a0",
            regs: &[("a0", 0x00800000)],
            mem: 0x0,
            out: ("v0", 0xffffffff80000000),
        },
    ],
    ..MIPS
};

const MIPS32_R6: Isa = Isa {
    language: "MIPS:BE:32:R6",
    cases: &[
        Case {
            name: "maddf_takes_any_ft_and_rounds_once",
            code: "46160818",
            regs: &[("f0", 0xbf801000), ("f1", 0x3f800800), ("f22", 0x3f800800)],
            mem: 0x0,
            out: ("f0", 0x33800000),
        },
        Case {
            name: "msubf_subtracts_the_product",
            code: "46020819",
            regs: &[("f0", 0x40e00000), ("f1", 0x40000000), ("f2", 0x40400000)],
            mem: 0x0,
            out: ("f0", 0x3f800000),
        },
        // A signaling operand is still signaling when the operation sees it, so
        // it leads over the quiet addend.
        Case {
            name: "msubf_leaves_a_nan_factor_unnegated",
            code: "46020819",
            regs: &[("f0", 0x7fc00003), ("f1", 0x7f800005), ("f2", 0x40400000)],
            mem: 0x0,
            out: ("f0", 0x7fc00005),
        },
        Case {
            name: "selnez_takes_any_ft",
            code: "46020817",
            regs: &[("f1", 0x40000000), ("f2", 0x1)],
            mem: 0x0,
            out: ("f0", 0x40000000),
        },
    ],
    ..MIPS_R6
};

const LOONG_FLAGS_AND_SIGNS: Isa = Isa {
    cases: &[
        Case {
            name: "movcf2fr_writes_the_whole_register",
            code: "00d41401",
            regs: &[("fa0", 0xffffffffffffffff), ("fcc0", 0x0)],
            mem: 0x0,
            out: ("fa0", 0x0),
        },
        Case {
            name: "fnmadd_negates_a_zero_sum",
            code: "2088a108",
            regs: &[("fa0", 0x3ff0000000000000), ("fa1", 0x0), ("fa2", 0x0)],
            mem: 0x0,
            out: ("fa0", 0x8000000000000000),
        },
        Case {
            name: "fnmadd_leaves_a_nan_unnegated",
            code: "2088a108",
            regs: &[("fa1", 0x7ff8000000000001)],
            mem: 0x0,
            out: ("fa0", 0x7ff8000000000001),
        },
    ],
    ..LOONG
};

#[test]
fn mips64_reciprocals_negated_sums_and_word_results() {
    check(&MIPS_FP_WORDS);
}

/// Fails on a Release 6 language decoded with `REL6` clear, too.
#[test]
fn mips32_release_6_fused_and_select_with_any_source() {
    check(&MIPS32_R6);
}

#[test]
fn loongarch_condition_move_and_negated_fused_nan() {
    check(&LOONG_FLAGS_AND_SIGNS);
}
