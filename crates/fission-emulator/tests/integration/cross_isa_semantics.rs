//! Instructions of several instruction sets whose p-code disagreed with the
//! hardware.
//!
//! The expected values come from running the same code bytes on QEMU 8.2.2:
//! `qemu-m68k -cpu cfv4e` (ColdFire), `qemu-sh4eb` (SH-2 shifts and MAC.L),
//! `qemu-ppc -cpu e500v2` and `-cpu 440ep`, and `qemu-system-tricore -cpu
//! tc37x`. The SH MAC.W and saturating MAC rows follow the software manual:
//! QEMU reads longwords for MAC.W and truncates a saturating MAC.L. So do the
//! PPC440 accumulating rows: QEMU leaves rD unchanged for several of them
//! (`maclhw r5,r3,r4`); its multiply-only rows agree with the manual's
//! arithmetic used here, and the ColdFire MVZ rows follow the CFPRM, which
//! clears N where QEMU takes it from the source's sign.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::arch::vector::{UpperBitsPolicy, VectorIsa, apply_vector_write};
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_pcode_ir::ir::Varnode;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x50_0000;

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    /// The status register the run starts with (SH's S bit).
    sr: u64,
    code: &'static str,
    expected: &'static [u64],
}

struct Isa {
    language: &'static str,
    /// The language whose `ArchInfo` drives the run: TriCore has none, and its
    /// straight-line code needs only a little-endian 32-bit machine.
    arch: &'static str,
    /// A branch to itself, placed after the code under test: the run stops
    /// there, and nothing past it is decoded.
    halt: &'static str,
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// `code`, then the ISA's branch to itself.
fn halted(isa: &Isa, code: &str) -> (Vec<u8>, u64) {
    let mut code = bytes(code);
    let end = CODE + code.len() as u64;
    code.extend(bytes(isa.halt));
    (code, end)
}

/// A bare-metal machine with `code` mapped at [`CODE`] and a data page at [`DATA`].
fn machine(isa: &Isa, code: &[u8]) -> Result<Emulator, String> {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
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
        .arch_spec(isa.language)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(isa.arch, Some(&binary)).map_err(|e| e.to_string())?;
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(2000));
    let ram = emu.state.ram_space();
    emu.state.page_map.map_region(CODE, 0x1000, prot::RWX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    emu.state.write_space(ram, CODE, code).unwrap();
    Ok(emu)
}

/// Run `code` from `entry` (`CODE`, with the low bit selecting a compressed
/// ISA) until `end`, then read `outputs`.
fn run(
    isa: &Isa,
    code: &[u8],
    entry: u64,
    end: u64,
    inputs: &[(&str, u64)],
    outputs: &[&str],
) -> Result<Vec<u64>, String> {
    let mut emu = machine(isa, code)?;
    for &(name, value) in inputs {
        emu.write_register_u64(name, value)
            .map_err(|e| format!("write {name}: {e:#}"))?;
    }
    emu.pc = emu.normalize_low_bit_code_entry(entry);
    let outcome = emu.run_until_pc(end).map_err(|e| format!("{e:#}"))?;
    if emu.pc != end {
        return Err(format!("stopped at {:#x}: {outcome:?}", emu.pc));
    }
    outputs
        .iter()
        .map(|name| emu.read_register_u64(name).map_err(|e| e.to_string()))
        .collect()
}

/// Every row runs straight through its code.
fn check(isa: Isa, cases: &[Case], inputs: &[(&str, u64)], outputs: &[&str]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let (code, end) = halted(&isa, case.code);
            let mut inputs = inputs.to_vec();
            if case.sr != 0 {
                inputs.push(("sr", case.sr));
            }
            let got = run(&isa, &code, CODE, end, &inputs, outputs);
            (got.as_deref() != Ok(case.expected)).then(|| match got {
                Ok(got) => format!("{}: got {got:x?}, expected {:x?}", case.name, case.expected),
                Err(error) => format!("{}: {error}", case.name),
            })
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} rows wrong:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

#[test]
fn coldfire_remainders_flags_and_saturation() {
    let isa = Isa {
        language: "68000:BE:32:Coldfire",
        arch: "68000:BE:32:Coldfire",
        halt: "60fe",
    };
    let outputs = ["D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7"];
    check(isa, COLDFIRE, &[("SP", DATA + 0x800)], &outputs);
}

#[test]
fn sh2_shifts_by_zero_and_multiply_accumulate() {
    let isa = Isa {
        language: "SuperH:BE:32:SH-2A",
        arch: "SuperH:BE:32:SH-2A",
        halt: "affe0009",
    };
    check(isa, SH2, &[("r15", DATA + 0x800)], &["r2", "r3"]);
}

#[test]
fn powerpc_spe_lanes_compares_and_multiplies() {
    let isa = Isa {
        language: "PowerPC:BE:32:e500",
        arch: "PowerPC:BE:32:e500",
        halt: "48000000",
    };
    check(isa, SPE, &[], &["r5", "r6", "r7", "r8"]);
}

#[test]
fn powerpc_4xx_halfword_multiply_accumulate() {
    let isa = Isa {
        language: "PowerPC:BE:32:4xx",
        arch: "PowerPC:BE:32:4xx",
        halt: "48000000",
    };
    check(isa, PPC4XX, &[], &["r5", "r6", "r7", "r8"]);
}

#[test]
fn tricore_wide_products_compares_and_shuffle() {
    let isa = Isa {
        language: "tricore:LE:32:default",
        arch: "RISCV:LE:32:default",
        halt: "3c00",
    };
    // d4 and d5 are the operands, E[6] the addend and d2/d3 the result.
    let inputs = [
        ("d2", 0x54),
        ("d3", 0),
        ("d4", 0x89ab_cdef),
        ("d5", 0xfedc_ba98),
        ("d6", 0x1111_1111),
        ("d7", 0x2222_2222),
    ];
    let rows: Vec<Case> = TRICORE.iter().chain(TRICORE_FRACTIONS).copied().collect();
    check(isa, &rows, &inputs, &["d2", "d3"]);
}

/// `imm` applies to the instruction after it alone, so the delay slot of the
/// branch it prefixes keeps its own sign-extended immediate.
#[test]
fn microblaze_imm_prefix_does_not_reach_the_delay_slot() {
    let isa = Isa {
        language: "MicroBlaze:BE:32:default",
        arch: "MicroBlaze:BE:32:default",
        halt: "b8000000",
    };
    // imm 0; brid +8; addik r3,r0,-1 (in the delay slot)
    let (code, end) = halted(&isa, "b0000000b81000083060ffff");
    let got = run(&isa, &code, CODE, end, &[], &["r3"]);
    assert_eq!(got, Ok(vec![0xffff_ffff]));
}

/// The delay slot is measured in the branch's ISA mode: a 16-bit microMIPS
/// instruction is not the 4 bytes a MIPS32 one is.
#[test]
fn micromips_links_past_its_16_bit_delay_slot() {
    let isa = Isa {
        language: "MIPS:LE:32:micro",
        arch: "MIPS:LE:32:micro",
        halt: "ffcf000c",
    };
    // jalrs16 $25; move16 $3,$5 (mipsel-linux-gnu-as -mmicromips)
    let mut code = bytes("f945650c");
    code.resize(0x40, 0);
    let target = CODE + 0x20;
    let got = run(
        &isa,
        &code,
        CODE | 1,
        target,
        &[("t9", target | 1), ("a1", 0x1234)],
        &["ra", "v1"],
    );
    assert_eq!(got, Ok(vec![(CODE + 4) | 1, 0x1234]));
}

/// NEON userops on big-endian AArch64; values from `qemu-aarch64_be`.
#[test]
fn aarch64_big_endian_answers_neon_userops() {
    let isa = Isa {
        language: "AARCH64:BE:64:v8A",
        arch: "AARCH64:BE:64:v8A",
        halt: "00000014",
    };
    // movi v1.16b,#0xff; movi v2.16b,#0xff; fmov d0,x0; ucvtf d1,d0;
    // rev32 v2.8b,v0.8b; fmov x2,d1; fmov x3,v1.d[1]; fmov x4,d2;
    // fmov x5,v2.d[1] (instructions are little-endian).
    let (code, end) = halted(
        &isa,
        "e1e7074fe2e7074f0000679e01d8617e0208202e2200669e2300ae9e4400669e4500ae9e",
    );
    let got = run(
        &isa,
        &code,
        CODE,
        end,
        &[("x0", 0x0102_0304_0506_0708)],
        &["x2", "x3", "x4", "x5"],
    );
    assert_eq!(
        got,
        Ok(vec![0x4370_2030_4050_6070, 0, 0x0403_0201_0807_0605, 0])
    );
}

/// A D-register write clears the rest of its Q register, which precedes the value in big-endian
/// storage, and leaves the next register alone.
#[test]
fn aarch64_big_endian_vector_write_stays_in_its_register() {
    let isa = Isa {
        language: "AARCH64:BE:64:v8A",
        arch: "AARCH64:BE:64:v8A",
        halt: "00000014",
    };
    let mut emu = machine(&isa, &bytes(isa.halt)).expect("machine");
    let find = |name: &str| *emu.register_map.get(name).expect("register");
    let ((space_id, q1, _), (_, d1, size)) = (find("q1"), find("d1"));
    assert_eq!((d1, size), (q1 + 8, 8));
    emu.state.write_space(space_id, q1, &[0xaa; 24]).unwrap();
    let out = Varnode {
        space_id,
        offset: d1,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let policy = UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 16 };
    let lanes = [1, 2, 3, 4, 5, 6, 7, 8];
    apply_vector_write(&mut emu, &out, &lanes, VectorIsa::AArch64, policy).expect("write");
    assert_eq!(
        emu.state.read_space(space_id, q1, 24).unwrap(),
        [[0; 8], [8, 7, 6, 5, 4, 3, 2, 1], [0xaa; 8]].concat()
    );
}

/// nanoMIPS is not MIPS32: its language id only ends like one.
#[test]
fn nanomips_gets_its_own_architecture() {
    for language in ["nanoMIPS:LE:32:default", "nanoMIPS:BE:32:default"] {
        let arch = ArchInfo::from_language_id(language, None).expect(language);
        assert_eq!(arch.name, language);
    }
}

const COLDFIRE: &[Case] = &[
    Case {
        name: "rems_pos",
        sr: 0,
        code: "203c000f424372614c41080242c3",
        expected: &[0xf4243, 0x61, 0x1e, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "remu_pos",
        sr: 0,
        code: "203c000f424372614c41000242c3",
        expected: &[0xf4243, 0x61, 0x1e, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divs_pos",
        sr: 0,
        code: "203c000f424372614c41080042c3",
        expected: &[0x2845, 0x61, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divu_pos",
        sr: 0,
        code: "2a3c000f424372614c41500542c3",
        expected: &[0x0, 0x61, 0x0, 0x0, 0x0, 0x2845, 0x0, 0x0],
    },
    Case {
        name: "rems_neg",
        sr: 0,
        code: "203cfff0bdc172074c41080242c3",
        expected: &[0xfff0bdc1, 0x7, 0x0, 0x8, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "remu_neg",
        sr: 0,
        code: "203cfff0bdc172074c41000242c3",
        expected: &[0xfff0bdc1, 0x7, 0x4, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divs_neg",
        sr: 0,
        code: "203cfff0bdc172074c41080042c3",
        expected: &[0xfffdd1f7, 0x7, 0x0, 0x8, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divu_neg",
        sr: 0,
        code: "2a3cfff0bdc172074c41500542c3",
        expected: &[0x0, 0x7, 0x0, 0x0, 0x0, 0x24901b1b, 0x0, 0x0],
    },
    Case {
        name: "rems_negden",
        sr: 0,
        code: "203c0001e24072f94c41080242c3",
        expected: &[0x1e240, 0xfffffff9, 0x4, 0x8, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "remu_negden",
        sr: 0,
        code: "203c0001e24072f94c41000242c3",
        expected: &[0x1e240, 0xfffffff9, 0x1e240, 0x4, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divs_negden",
        sr: 0,
        code: "203c0001e24072f94c41080042c3",
        expected: &[0xffffbb1c, 0xfffffff9, 0x0, 0x8, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divu_negden",
        sr: 0,
        code: "2a3c0001e24072f94c41500542c3",
        expected: &[0x0, 0xfffffff9, 0x0, 0x4, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "rems_wide",
        sr: 0,
        code: "70fe72034c41080242c3",
        expected: &[0xfffffffe, 0x3, 0xfffffffe, 0x4, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "remu_wide",
        sr: 0,
        code: "70fe72034c41000242c3",
        expected: &[0xfffffffe, 0x3, 0x2, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divs_wide",
        sr: 0,
        code: "70fe72034c41080042c3",
        expected: &[0x0, 0x3, 0x0, 0x4, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "divu_wide",
        sr: 0,
        code: "7afe72034c41500542c3",
        expected: &[0x0, 0x3, 0x0, 0x0, 0x0, 0x55555554, 0x0, 0x0],
    },
    Case {
        name: "rems_zero_quotient",
        sr: 0,
        code: "700372054c41080242c3",
        expected: &[0x3, 0x5, 0x3, 0x4, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_b_neg",
        sr: 0,
        code: "203c1234f08044fc0017730042c3",
        expected: &[0x1234f080, 0xffffff80, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_b_pos",
        sr: 0,
        code: "203cffff007f44fc0017730042c3",
        expected: &[0xffff007f, 0x7f, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_b_zero",
        sr: 0,
        code: "203cffff000044fc0017730042c3",
        expected: &[0xffff0000, 0x0, 0x0, 0x14, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_w_neg",
        sr: 0,
        code: "203c1234f08044fc0017734042c3",
        expected: &[0x1234f080, 0xfffff080, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_w_pos",
        sr: 0,
        code: "203cffff007f44fc0017734042c3",
        expected: &[0xffff007f, 0x7f, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvs_w_zero",
        sr: 0,
        code: "203cffff000044fc0017734042c3",
        expected: &[0xffff0000, 0x0, 0x0, 0x14, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_b_neg",
        sr: 0,
        code: "203c1234f08044fc0017738042c3",
        expected: &[0x1234f080, 0x80, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_b_pos",
        sr: 0,
        code: "203cffff007f44fc0017738042c3",
        expected: &[0xffff007f, 0x7f, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_b_zero",
        sr: 0,
        code: "203cffff000044fc0017738042c3",
        expected: &[0xffff0000, 0x0, 0x0, 0x14, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_w_neg",
        sr: 0,
        code: "203c1234f08044fc001773c042c3",
        expected: &[0x1234f080, 0xf080, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_w_pos",
        sr: 0,
        code: "203cffff007f44fc001773c042c3",
        expected: &[0xffff007f, 0x7f, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mvz_w_zero",
        sr: 0,
        code: "203cffff000044fc001773c042c3",
        expected: &[0xffff0000, 0x0, 0x0, 0x14, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mov3q_minus",
        sr: 0,
        code: "44fc0017a14142c3",
        expected: &[0x0, 0xffffffff, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "mov3q_five",
        sr: 0,
        code: "44fc0017ab4142c3",
        expected: &[0x0, 0x5, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_pos_v",
        sr: 0,
        code: "203c1234567844fc001f4c8042c3",
        expected: &[0x80000000, 0x0, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_pos_nov",
        sr: 0,
        code: "203c1234567844fc001d4c8042c3",
        expected: &[0x12345678, 0x0, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_neg_v",
        sr: 0,
        code: "203c8765432144fc001f4c8042c3",
        expected: &[0x7fffffff, 0x0, 0x0, 0x10, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_neg_nov",
        sr: 0,
        code: "203c8765432144fc001d4c8042c3",
        expected: &[0x87654321, 0x0, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_zero_v",
        sr: 0,
        code: "700044fc001f4c8042c3",
        expected: &[0x80000000, 0x0, 0x0, 0x18, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "sats_zero_nov",
        sr: 0,
        code: "700044fc001d4c8042c3",
        expected: &[0x0, 0x0, 0x0, 0x14, 0x0, 0x0, 0x0, 0x0],
    },
];

const SH2: &[Case] = &[
    Case {
        name: "shld_zero",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e000600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x80000001, 0x0],
    },
    Case {
        name: "shld_left4",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e004600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x10, 0x0],
    },
    Case {
        name: "shld_left32",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e020600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x80000001, 0x0],
    },
    Case {
        name: "shld_right4",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0fc600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x8000000, 0x0],
    },
    Case {
        name: "shld_right32",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0e0600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x0, 0x0],
    },
    Case {
        name: "shld_right33",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0df600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x40000000, 0x0],
    },
    Case {
        name: "shld_right64",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0c0600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421d",
        expected: &[0x0, 0x0],
    },
    Case {
        name: "shad_zero",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e000600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0x80000001, 0x0],
    },
    Case {
        name: "shad_left4",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e004600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0x10, 0x0],
    },
    Case {
        name: "shad_left32",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e020600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0x80000001, 0x0],
    },
    Case {
        name: "shad_right4",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0fc600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0xf8000000, 0x0],
    },
    Case {
        name: "shad_right32",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0e0600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0xffffffff, 0x0],
    },
    Case {
        name: "shad_right33",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0df600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0xc0000000, 0x0],
    },
    Case {
        name: "shad_right64",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0c0600c210be2804218e000600c220b4218e000600c220b4218e001600c220b421c",
        expected: &[0xffffffff, 0x0],
    },
    Case {
        name: "macl_pos",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e003600c210b2f1664f3e1004118e000600c210b4118e000600c210b4118e004600c210b2f1665f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e005600c210b411a054f020a031ae400e500",
        expected: &[0x0, 0x11],
    },
    Case {
        name: "macw_pos",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e003600c210b2f1564f3e1004118e000600c210b4118e000600c210b4118e004600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e005600c210b411a454f020a031ae400e500",
        expected: &[0x0, 0x11],
    },
    Case {
        name: "macl_neg",
        sr: 0,
        code: "e1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b2f1664f3e1004118e000600c210b4118e000600c210b4118e007600c210b2f1665f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e005600c210b411a054f020a031ae400e500",
        expected: &[0xffffffff, 0xfffffffe],
    },
    Case {
        name: "macw_neg",
        sr: 0,
        code: "e1004118e000600c210b4118e0ff600c210b4118e0ff600c210b2f1564f3e1004118e000600c210b4118e000600c210b4118e007600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e005600c210b411a454f020a031ae400e500",
        expected: &[0xffffffff, 0xfffffffe],
    },
    Case {
        name: "macl_carry",
        sr: 0,
        code: "e17f4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b2f1664f3e17f4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b2f1665f3e1004118e000600c210b4118e000600c210b4118e001600c210b410ae1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a054f020a031ae400e500",
        expected: &[0x40000001, 0x0],
    },
    Case {
        name: "macw_carry",
        sr: 0,
        code: "e1004118e000600c210b4118e07f600c210b4118e0ff600c210b2f1564f3e1004118e000600c210b4118e0ff600c210b4118e0ff600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e001600c210b410ae1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a454f020a031ae400e500",
        expected: &[0x1, 0xffff8000],
    },
    Case {
        name: "macl_borrow",
        sr: 0,
        code: "e1804118e000600c210b4118e000600c210b4118e000600c210b2f1664f3e17f4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b2f1665f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e000600c210b411a054f020a031ae400e500",
        expected: &[0xc0000000, 0x80000000],
    },
    Case {
        name: "macw_borrow",
        sr: 0,
        code: "e1004118e000600c210b4118e080600c210b4118e000600c210b2f1564f3e1004118e000600c210b4118e0ff600c210b4118e0ff600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e000600c210b411a454f020a031ae400e500",
        expected: &[0x0, 0x8000],
    },
    Case {
        name: "macl_mixed",
        sr: 0,
        code: "e1fe4118e0dc600c210b4118e0ba600c210b4118e098600c210b2f1664f3e1764118e054600c210b4118e032600c210b4118e010600c210b2f1665f3e1124118e034600c210b4118e056600c210b4118e078600c210b410ae19a4118e0bc600c210b4118e0de600c210b4118e0f0600c210b411a054f020a031ae400e500",
        expected: &[0x11adb4ae, 0xeeda3870],
    },
    Case {
        name: "macw_mixed",
        sr: 0,
        code: "e1004118e000600c210b4118e0fe600c210b4118e0dc600c210b2f1564f3e1004118e000600c210b4118e032600c210b4118e010600c210b2f1565f3e1124118e034600c210b4118e056600c210b4118e078600c210b410ae19a4118e0bc600c210b4118e0de600c210b4118e0f0600c210b411a454f020a031ae400e500",
        expected: &[0x12345678, 0x9a83c4b0],
    },
    Case {
        name: "macl_low",
        sr: 0,
        code: "e1004118e001600c210b4118e000600c210b4118e001600c210b2f1664f3e1004118e001600c210b4118e0ff600c210b4118e0ff600c210b2f1665f3e1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b410ae1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a054f020a031ae400e500",
        expected: &[0x2, 0xfffe],
    },
    Case {
        name: "macw_low",
        sr: 0,
        code: "e1004118e000600c210b4118e000600c210b4118e001600c210b2f1564f3e1004118e000600c210b4118e0ff600c210b4118e0ff600c210b2f1565f3e1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b410ae1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a454f020a031ae400e500",
        expected: &[0xffffffff, 0xfffffffe],
    },
    Case {
        name: "macl_saturate_high",
        sr: 2,
        code: "e1004118e000600c210b4118e010600c210b4118e000600c210b2f1664f3e1004118e000600c210b4118e010600c210b4118e000600c210b2f1665f3e1004118e000600c210b4118e07f600c210b4118e0ff600c210b410ae1ff4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a054f020a031ae400e500",
        expected: &[0x7fff, 0xffffffff],
    },
    Case {
        name: "macl_saturate_low",
        sr: 2,
        code: "e1ff4118e0ff600c210b4118e0f0600c210b4118e000600c210b2f1664f3e1004118e000600c210b4118e010600c210b4118e000600c210b2f1665f3e1ff4118e0ff600c210b4118e080600c210b4118e000600c210b410ae1004118e000600c210b4118e000600c210b4118e000600c210b411a054f020a031ae400e500",
        expected: &[0xffff8000, 0x0],
    },
    Case {
        name: "macw_saturate_high",
        sr: 2,
        code: "e1004118e000600c210b4118e010600c210b4118e000600c210b2f1564f3e1004118e000600c210b4118e010600c210b4118e000600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae17f4118e0ff600c210b4118e0ff600c210b4118e0ff600c210b411a454f020a031ae400e500",
        expected: &[0x0, 0x7fffffff],
    },
    Case {
        name: "macw_saturate_low",
        sr: 2,
        code: "e1004118e000600c210b4118e0f0600c210b4118e000600c210b2f1564f3e1004118e000600c210b4118e010600c210b4118e000600c210b2f1565f3e1004118e000600c210b4118e000600c210b4118e000600c210b410ae1804118e000600c210b4118e000600c210b4118e000600c210b411a454f020a031ae400e500",
        expected: &[0x0, 0x80000000],
    },
];

const SPE: &[Case] = &[
    Case {
        name: "evaddw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32200",
        expected: &[0x1, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evaddw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32200",
        expected: &[0x3ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evaddw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32200",
        expected: &[0x1f1234567c, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsubfw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32204",
        expected: &[0xfffffffe00000003, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsubfw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32204",
        expected: &[0x1ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsubfw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32204",
        expected: &[0x23edcba98c, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnand_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3221e",
        expected: &[0xfffffffefffffffd, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnand_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3221e",
        expected: &[0xffffffffffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnand_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3221e",
        expected: &[0xffffffdfffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnor_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32218",
        expected: &[0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnor_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32218",
        expected: &[0xfffffffc00000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evnor_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32218",
        expected: &[0xedcba983, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evorc_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3221b",
        expected: &[0x80000001ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evorc_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3221b",
        expected: &[0xfffffffd80000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evorc_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3221b",
        expected: &[0xfffffffefffffffb, 0x0, 0x0, 0x0],
    },
    Case {
        name: "eveqv_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32219",
        expected: &[0x100000002, 0x0, 0x0, 0x0],
    },
    Case {
        name: "eveqv_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32219",
        expected: &[0xfffffffc00000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "eveqv_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32219",
        expected: &[0x20edcba983, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evand_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32211",
        expected: &[0x100000002, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evand_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32211",
        expected: &[0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evand_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32211",
        expected: &[0x2000000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evandc_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32212",
        expected: &[0x80000000fffffffd, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evandc_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32212",
        expected: &[0x180000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evandc_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32212",
        expected: &[0xffffffde12345678, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evor_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32217",
        expected: &[0xffffffffffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evor_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32217",
        expected: &[0x3ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evor_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32217",
        expected: &[0xffffffff1234567c, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evxor_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32216",
        expected: &[0xfffffffefffffffd, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evxor_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32216",
        expected: &[0x3ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evxor_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32216",
        expected: &[0xffffffdf1234567c, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evslw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32224",
        expected: &[0xfffffffc, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evslw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32224",
        expected: &[0x400000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evslw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32224",
        expected: &[0x23456780, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrlw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32228",
        expected: &[0xc0000000ffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrlw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32228",
        expected: &[0x440000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrlw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32228",
        expected: &[0xfffffffd23456781, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsrwu_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32220",
        expected: &[0x3fffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsrwu_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32220",
        expected: &[0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsrwu_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32220",
        expected: &[0x1234567, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evneg_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a30209",
        expected: &[0x7fffffff00000001, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evneg_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a30209",
        expected: &[0xffffffff80000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evneg_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a30209",
        expected: &[0x2edcba988, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evabs_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a30208",
        expected: &[0x7fffffff00000001, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evabs_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a30208",
        expected: &[0x180000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evabs_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a30208",
        expected: &[0x212345678, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlsw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3020e",
        expected: &[0x100000020, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlsw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3020e",
        expected: &[0x1f00000001, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlsw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3020e",
        expected: &[0x1f00000003, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlzw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3020d",
        expected: &[0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlzw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3020d",
        expected: &[0x1f00000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcntlzw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3020d",
        expected: &[0x3, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrndw_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3020c",
        expected: &[0x8000000000000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrndw_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3020c",
        expected: &[0x80000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrndw_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3020c",
        expected: &[0x12340000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evrlwi_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a33a2a10c3022a10e32a231103fa22",
        expected: &[
            0xc0ffffffff,
            0x80000001ffffffff,
            0xfc000000ffffffff,
            0x100000001,
        ],
    },
    Case {
        name: "evrlwi_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a33a2a10c3022a10e32a231103fa22",
        expected: &[0x8000000040, 0x180000000, 0xfc000000, 0x1],
    },
    Case {
        name: "evrlwi_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a33a2a10c3022a10e32a231103fa22",
        expected: &[
            0xffffff7f1a2b3c09,
            0xfffffffe12345678,
            0xffffffff0091a2b3,
            0x100000000,
        ],
    },
    Case {
        name: "evslwi_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a34a2610d11a0210f11a06",
        expected: &[0x200fffffe00, 0x8000001200000010, 0x7ffffff0ffffffee, 0x0],
    },
    Case {
        name: "evslwi_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a34a2610d11a0210f11a06",
        expected: &[0x20000000000, 0x1280000011, 0xfffffff07fffffef, 0x0],
    },
    Case {
        name: "evslwi_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a34a2610d11a0210f11a06",
        expected: &[0xfffffc0068acf000, 0xf12345689, 0xffffffed12345667, 0x0],
    },
    Case {
        name: "evsplat",
        sr: 0,
        code: "10bd022910c7022910fd022b1107022b",
        expected: &[
            0xfffffffdfffffffd,
            0x700000007,
            0xe8000000e8000000,
            0x3800000038000000,
        ],
    },
    Case {
        name: "evcmpeq_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223410831a3413841a347ca00026",
        expected: &[0xf000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpeq_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223410831a3413841a347ca00026",
        expected: &[0xf000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpeq_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223410831a3413841a347ca00026",
        expected: &[0xf000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgts_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223110831a3113841a317ca00026",
        expected: &[0xf, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgts_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223110831a3113841a317ca00026",
        expected: &[0xf, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgts_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223110831a3113841a317ca00026",
        expected: &[0x6000000a, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgtu_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223010831a3013841a307ca00026",
        expected: &[0xf0000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgtu_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223010831a3013841a307ca00026",
        expected: &[0x6000000a, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpgtu_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223010831a3013841a307ca00026",
        expected: &[0xf0000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmplts_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223310831a3313841a337ca00026",
        expected: &[0xf0000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmplts_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223310831a3313841a337ca00026",
        expected: &[0xf0000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmplts_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223310831a3313841a337ca00026",
        expected: &[0xa0000006, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpltu_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223210831a3213841a327ca00026",
        expected: &[0xf, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpltu_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223210831a3213841a327ca00026",
        expected: &[0xa0000006, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evcmpltu_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223210831a3213841a327ca00026",
        expected: &[0xf, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsel_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d1003223110a322781303223210c3227e",
        expected: &[0x7fffffff00000002, 0x7fffffff00000002, 0x0, 0x0],
    },
    Case {
        name: "evsel_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d1003223110a322781303223210c3227e",
        expected: &[0x27fffffff, 0x17fffffff, 0x0, 0x0],
    },
    Case {
        name: "evsel_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d1003223110a322781303223210c3227e",
        expected: &[0x2112345678, 0x2100000004, 0x0, 0x0],
    },
    Case {
        name: "evmwsmi_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32459",
        expected: &[0xfffffffffffffffe, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwsmi_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32459",
        expected: &[0xc000000080000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwsmi_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32459",
        expected: &[0x48d159e0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwumi_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a32458",
        expected: &[0x1fffffffe, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwumi_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a32458",
        expected: &[0x3fffffff80000000, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwumi_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a32458",
        expected: &[0x48d159e0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evmwsmia_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3247910c3255910e4255911032478",
        expected: &[0xfffffffffffffffe, 0xfffffffffffffffc, 0x0, 0x1fffffffe],
    },
    Case {
        name: "evmwsmia_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3247910c3255910e4255911032478",
        expected: &[
            0xc000000080000000,
            0x8000000100000000,
            0xc000000000000001,
            0x3fffffff80000000,
        ],
    },
    Case {
        name: "evmwsmia_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3247910c3255910e4255911032478",
        expected: &[0x48d159e0, 0x91a2b3c0, 0x91a2b3d0, 0x48d159e0],
    },
    Case {
        name: "evextsb_evextsh",
        sr: 0,
        code: "3c6089ab606380013d601234616b5680106b1a2d10a3020a10c3020b3d608765616b43fe3c807fff60847f7f108b222d10e4020a1104020b",
        expected: &[
            0xffffff8000000001,
            0x5680ffff8001,
            0xfffffffe0000007f,
            0x43fe00007f7f,
        ],
    },
    Case {
        name: "brinc_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a3220f10c5220f10e41a0f",
        expected: &[0xffff0000, 0xffff0002, 0x8002, 0x0],
    },
    Case {
        name: "brinc_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a3220f10c5220f10e41a0f",
        expected: &[0x80008000, 0x80004000, 0x7fff0000, 0x0],
    },
    Case {
        name: "brinc_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a3220f10c5220f10e41a0f",
        expected: &[0x12340004, 0x12340000, 0x4000, 0x0],
    },
    Case {
        name: "efscfui_x",
        sr: 0,
        code: "3c60ffff6063ffff3d608000616b0001106b1a2d3c800000608400023d607fff616bffff108b222d10a01ad010c01ad110e01a9011001a91",
        expected: &[
            0x4f800000,
            0xbf800000,
            0x4f0000004f800000,
            0xcf000000bf800000,
        ],
    },
    Case {
        name: "efscfui_y",
        sr: 0,
        code: "3c608000606300003d600000616b0001106b1a2d3c807fff6084ffff3d600000616b0002108b222d10a01ad010c01ad110e01a9011001a91",
        expected: &[
            0x4f000000,
            0xcf000000,
            0x3f8000004f000000,
            0x3f800000cf000000,
        ],
    },
    Case {
        name: "efscfui_z",
        sr: 0,
        code: "3c601234606356783d60ffff616bfffe106b1a2d3c800000608400043d600000616b0021108b222d10a01ad010c01ad110e01a9011001a91",
        expected: &[
            0x4d91a2b4,
            0x4d91a2b4,
            0x4f8000004d91a2b4,
            0xc00000004d91a2b4,
        ],
    },
    Case {
        name: "evsrws_small",
        sr: 0,
        code: "3c60ffff6063fff03d608000616b0001106b1a2d3c800000608400043d600000616b001f108b222d10a32221",
        expected: &[0xffffffffffffffff, 0x0, 0x0, 0x0],
    },
    Case {
        name: "evsrws_zero",
        sr: 0,
        code: "3c607fff6063fff03d608000616b0001106b1a2d3c80ffff6084ffc13d600000616b0000108b222d10a32221",
        expected: &[0x800000013ffffff8, 0x0, 0x0, 0x0],
    },
];

const PPC4XX: &[Case] = &[
    Case {
        name: "mullhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff10a3235010c3231010e3235111032311",
        expected: &[0xc0008000, 0x3fff8000, 0xc0008000, 0x3fff8000],
    },
    Case {
        name: "mullhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a323517cc102a67c0103a67c0ff1203ce07fff60e7ffff10e323117d0102a6",
        expected: &[0xc0008000, 0x0, 0x3fff8000, 0x0],
    },
    Case {
        name: "mullhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c8000026084000310a3235010c3231010e3235111032311",
        expected: &[0xfffffffd, 0x2fffd, 0xfffffffd, 0x2fffd],
    },
    Case {
        name: "mullhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a323517cc102a67c0103a67c0ff1203ce0800060e7000010e323117d0102a6",
        expected: &[0xfffffffd, 0x0, 0x2fffd, 0x0],
    },
    Case {
        name: "mullhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc10a3235010c3231010e3235111032311",
        expected: &[0x2fb5302c, 0x51d6302c, 0x2fb5302c, 0x51d6302c],
    },
    Case {
        name: "mullhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a323517cc102a67c0103a67c0ff1203ce0ffff60e7fff010e323117d0102a6",
        expected: &[0x2fb5302c, 0x0, 0x51d6302c, 0x0],
    },
    Case {
        name: "maclhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a323583cc07fff60c6ffff10c323183ce07fff60e7ffff10e323d83d007fff6108ffff11032398",
        expected: &[0x40007fff, 0xbfff7fff, 0x40007fff, 0xbfff7fff],
    },
    Case {
        name: "maclhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a323d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e323987d0102a6",
        expected: &[0x40007fff, 0x0, 0xbfff7fff, 0x0],
    },
    Case {
        name: "maclhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a323583cc0800060c6000010c323183ce0800060e7000010e323d83d0080006108000011032398",
        expected: &[0x7ffffffd, 0x8002fffd, 0x80000000, 0x8002fffd],
    },
    Case {
        name: "maclhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a323d87cc102a67c0103a67c0ff1203ce0800060e7000010e323987d0102a6",
        expected: &[0x80000000, 0x0, 0x8002fffd, 0x0],
    },
    Case {
        name: "maclhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a323583cc0ffff60c6fff010c323183ce0ffff60e7fff010e323d83d00ffff6108fff011032398",
        expected: &[0x2fb5301c, 0x51d6301c, 0x2fb5301c, 0xffffffff],
    },
    Case {
        name: "maclhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a323d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e323987d0102a6",
        expected: &[0x2fb5301c, 0x0, 0xffffffff, 0x0],
    },
    Case {
        name: "nmaclhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3235c3cc07fff60c6ffff10c323dc7ce102a67d000026",
        expected: &[0xbfff7fff, 0x7fffffff, 0x0, 0x0],
    },
    Case {
        name: "nmaclhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3235c3cc0800060c6000010c323dc7ce102a67d000026",
        expected: &[0x80000003, 0x80000003, 0x0, 0x0],
    },
    Case {
        name: "nmaclhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3235c3cc0ffff60c6fff010c323dc7ce102a67d000026",
        expected: &[0xd04acfc4, 0xd04acfc4, 0x0, 0x0],
    },
    Case {
        name: "macolhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a327583cc07fff60c6ffff10c327183ce07fff60e7ffff10e327d83d007fff6108ffff11032798",
        expected: &[0x40007fff, 0xbfff7fff, 0x40007fff, 0xbfff7fff],
    },
    Case {
        name: "macolhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a327d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e327987d0102a6",
        expected: &[0x40007fff, 0x0, 0xbfff7fff, 0x0],
    },
    Case {
        name: "macolhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a327583cc0800060c6000010c327183ce0800060e7000010e327d83d0080006108000011032798",
        expected: &[0x7ffffffd, 0x8002fffd, 0x80000000, 0x8002fffd],
    },
    Case {
        name: "macolhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a327d87cc102a67c0103a67c0ff1203ce0800060e7000010e327987d0102a6",
        expected: &[0x80000000, 0xc0000000, 0x8002fffd, 0x0],
    },
    Case {
        name: "macolhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a327583cc0ffff60c6fff010c327183ce0ffff60e7fff010e327d83d00ffff6108fff011032798",
        expected: &[0x2fb5301c, 0x51d6301c, 0x2fb5301c, 0xffffffff],
    },
    Case {
        name: "macolhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a327d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e327987d0102a6",
        expected: &[0x2fb5301c, 0x0, 0xffffffff, 0xc0000000],
    },
    Case {
        name: "nmacolhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3275c3cc07fff60c6ffff10c327dd7ce102a67d000026",
        expected: &[0xbfff7fff, 0x7fffffff, 0xc0000000, 0x50000000],
    },
    Case {
        name: "nmacolhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3275c3cc0800060c6000010c327dd7ce102a67d000026",
        expected: &[0x80000003, 0x80000003, 0x0, 0x80000000],
    },
    Case {
        name: "nmacolhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3275c3cc0ffff60c6fff010c327dd7ce102a67d000026",
        expected: &[0xd04acfc4, 0xd04acfc4, 0x0, 0x80000000],
    },
    Case {
        name: "mulchw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff10a3215010c3211010e3215111032111",
        expected: &[0x40000000, 0x40000000, 0x40000000, 0x40000000],
    },
    Case {
        name: "mulchw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a321517cc102a67c0103a67c0ff1203ce07fff60e7ffff10e321117d0102a6",
        expected: &[0x40000000, 0x0, 0x40000000, 0x0],
    },
    Case {
        name: "mulchw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c8000026084000310a3215010c3211010e3215111032111",
        expected: &[0xfffffffe, 0x1fffe, 0xfffffffe, 0x1fffe],
    },
    Case {
        name: "mulchw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a321517cc102a67c0103a67c0ff1203ce0800060e7000010e321117d0102a6",
        expected: &[0xfffffffe, 0x0, 0x1fffe, 0x0],
    },
    Case {
        name: "mulchw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc10a3215010c3211010e3215111032111",
        expected: &[0x8990cc, 0x86ca90cc, 0x8990cc, 0x86ca90cc],
    },
    Case {
        name: "mulchw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a321517cc102a67c0103a67c0ff1203ce0ffff60e7fff010e321117d0102a6",
        expected: &[0x8990cc, 0x0, 0x86ca90cc, 0x0],
    },
    Case {
        name: "macchw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a321583cc07fff60c6ffff10c321183ce07fff60e7ffff10e321d83d007fff6108ffff11032198",
        expected: &[0xbfffffff, 0xbfffffff, 0x7fffffff, 0xbfffffff],
    },
    Case {
        name: "macchw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a321d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e321987d0102a6",
        expected: &[0x7fffffff, 0x0, 0xbfffffff, 0x0],
    },
    Case {
        name: "macchw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a321583cc0800060c6000010c321183ce0800060e7000010e321d83d0080006108000011032198",
        expected: &[0x7ffffffe, 0x8001fffe, 0x80000000, 0x8001fffe],
    },
    Case {
        name: "macchw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a321d87cc102a67c0103a67c0ff1203ce0800060e7000010e321987d0102a6",
        expected: &[0x80000000, 0x0, 0x8001fffe, 0x0],
    },
    Case {
        name: "macchw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a321583cc0ffff60c6fff010c321183ce0ffff60e7fff010e321d83d00ffff6108fff011032198",
        expected: &[0x8990bc, 0x86ca90bc, 0x8990bc, 0xffffffff],
    },
    Case {
        name: "macchw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a321d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e321987d0102a6",
        expected: &[0x8990bc, 0x0, 0xffffffff, 0x0],
    },
    Case {
        name: "nmacchw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3215c3cc07fff60c6ffff10c321dc7ce102a67d000026",
        expected: &[0x3fffffff, 0x3fffffff, 0x0, 0x0],
    },
    Case {
        name: "nmacchw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3215c3cc0800060c6000010c321dc7ce102a67d000026",
        expected: &[0x80000002, 0x80000002, 0x0, 0x0],
    },
    Case {
        name: "nmacchw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3215c3cc0ffff60c6fff010c321dc7ce102a67d000026",
        expected: &[0xff766f24, 0xff766f24, 0x0, 0x0],
    },
    Case {
        name: "macochw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a325583cc07fff60c6ffff10c325183ce07fff60e7ffff10e325d83d007fff6108ffff11032598",
        expected: &[0xbfffffff, 0xbfffffff, 0x7fffffff, 0xbfffffff],
    },
    Case {
        name: "macochw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a325d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e325987d0102a6",
        expected: &[0x7fffffff, 0xc0000000, 0xbfffffff, 0x0],
    },
    Case {
        name: "macochw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a325583cc0800060c6000010c325183ce0800060e7000010e325d83d0080006108000011032598",
        expected: &[0x7ffffffe, 0x8001fffe, 0x80000000, 0x8001fffe],
    },
    Case {
        name: "macochw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a325d87cc102a67c0103a67c0ff1203ce0800060e7000010e325987d0102a6",
        expected: &[0x80000000, 0xc0000000, 0x8001fffe, 0x0],
    },
    Case {
        name: "macochw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a325583cc0ffff60c6fff010c325183ce0ffff60e7fff010e325d83d00ffff6108fff011032598",
        expected: &[0x8990bc, 0x86ca90bc, 0x8990bc, 0xffffffff],
    },
    Case {
        name: "macochw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a325d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e325987d0102a6",
        expected: &[0x8990bc, 0x0, 0xffffffff, 0xc0000000],
    },
    Case {
        name: "nmacochw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3255c3cc07fff60c6ffff10c325dd7ce102a67d000026",
        expected: &[0x3fffffff, 0x3fffffff, 0x0, 0x40000000],
    },
    Case {
        name: "nmacochw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3255c3cc0800060c6000010c325dd7ce102a67d000026",
        expected: &[0x80000002, 0x80000002, 0x0, 0x80000000],
    },
    Case {
        name: "nmacochw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3255c3cc0ffff60c6fff010c325dd7ce102a67d000026",
        expected: &[0xff766f24, 0xff766f24, 0x0, 0x80000000],
    },
    Case {
        name: "mulhhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff10a3205010c3201010e3205111032011",
        expected: &[0xc0008000, 0x3fff8000, 0xc0008000, 0x3fff8000],
    },
    Case {
        name: "mulhhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a320517cc102a67c0103a67c0ff1203ce07fff60e7ffff10e320117d0102a6",
        expected: &[0xc0008000, 0x0, 0x3fff8000, 0x0],
    },
    Case {
        name: "mulhhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c8000026084000310a3205010c3201010e3205111032011",
        expected: &[0xfffffffe, 0x1fffe, 0xfffffffe, 0x1fffe],
    },
    Case {
        name: "mulhhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a320517cc102a67c0103a67c0ff1203ce0800060e7000010e320117d0102a6",
        expected: &[0xfffffffe, 0x0, 0x1fffe, 0x0],
    },
    Case {
        name: "mulhhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc10a3205010c3201010e3205111032011",
        expected: &[0xffeb3cb0, 0x121f3cb0, 0xffeb3cb0, 0x121f3cb0],
    },
    Case {
        name: "mulhhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a320517cc102a67c0103a67c0ff1203ce0ffff60e7fff010e320117d0102a6",
        expected: &[0xffeb3cb0, 0x0, 0x121f3cb0, 0x0],
    },
    Case {
        name: "machhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a320583cc07fff60c6ffff10c320183ce07fff60e7ffff10e320d83d007fff6108ffff11032098",
        expected: &[0x40007fff, 0xbfff7fff, 0x40007fff, 0xbfff7fff],
    },
    Case {
        name: "machhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a320d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e320987d0102a6",
        expected: &[0x40007fff, 0x0, 0xbfff7fff, 0x0],
    },
    Case {
        name: "machhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a320583cc0800060c6000010c320183ce0800060e7000010e320d83d0080006108000011032098",
        expected: &[0x7ffffffe, 0x8001fffe, 0x80000000, 0x8001fffe],
    },
    Case {
        name: "machhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a320d87cc102a67c0103a67c0ff1203ce0800060e7000010e320987d0102a6",
        expected: &[0x80000000, 0x0, 0x8001fffe, 0x0],
    },
    Case {
        name: "machhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a320583cc0ffff60c6fff010c320183ce0ffff60e7fff010e320d83d00ffff6108fff011032098",
        expected: &[0xffeb3ca0, 0x121f3ca0, 0xffeb3ca0, 0xffffffff],
    },
    Case {
        name: "machhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a320d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e320987d0102a6",
        expected: &[0xffeb3ca0, 0x0, 0xffffffff, 0x0],
    },
    Case {
        name: "nmachhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3205c3cc07fff60c6ffff10c320dc7ce102a67d000026",
        expected: &[0xbfff7fff, 0x7fffffff, 0x0, 0x0],
    },
    Case {
        name: "nmachhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3205c3cc0800060c6000010c320dc7ce102a67d000026",
        expected: &[0x80000002, 0x80000002, 0x0, 0x0],
    },
    Case {
        name: "nmachhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3205c3cc0ffff60c6fff010c320dc7ce102a67d000026",
        expected: &[0x14c340, 0x14c340, 0x0, 0x0],
    },
    Case {
        name: "macohhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a324583cc07fff60c6ffff10c324183ce07fff60e7ffff10e324d83d007fff6108ffff11032498",
        expected: &[0x40007fff, 0xbfff7fff, 0x40007fff, 0xbfff7fff],
    },
    Case {
        name: "macohhw_flags_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff7c0103a67c0ff1203ca07fff60a5ffff10a324d87cc102a67c0103a67c0ff1203ce07fff60e7ffff10e324987d0102a6",
        expected: &[0x40007fff, 0x0, 0xbfff7fff, 0x0],
    },
    Case {
        name: "macohhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a324583cc0800060c6000010c324183ce0800060e7000010e324d83d0080006108000011032498",
        expected: &[0x7ffffffe, 0x8001fffe, 0x80000000, 0x8001fffe],
    },
    Case {
        name: "macohhw_flags_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400037c0103a67c0ff1203ca0800060a5000010a324d87cc102a67c0103a67c0ff1203ce0800060e7000010e324987d0102a6",
        expected: &[0x80000000, 0xc0000000, 0x8001fffe, 0x0],
    },
    Case {
        name: "macohhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a324583cc0ffff60c6fff010c324183ce0ffff60e7fff010e324d83d00ffff6108fff011032498",
        expected: &[0xffeb3ca0, 0x121f3ca0, 0xffeb3ca0, 0xffffffff],
    },
    Case {
        name: "macohhw_flags_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc7c0103a67c0ff1203ca0ffff60a5fff010a324d87cc102a67c0103a67c0ff1203ce0ffff60e7fff010e324987d0102a6",
        expected: &[0xffeb3ca0, 0x0, 0xffffffff, 0xc0000000],
    },
    Case {
        name: "nmacohhw_x",
        sr: 0,
        code: "3c607fff606380003c80800060847fff3ca07fff60a5ffff10a3245c3cc07fff60c6ffff10c324dd7ce102a67d000026",
        expected: &[0xbfff7fff, 0x7fffffff, 0xc0000000, 0x50000000],
    },
    Case {
        name: "nmacohhw_y",
        sr: 0,
        code: "3c60ffff6063ffff3c800002608400033ca0800060a5000010a3245c3cc0800060c6000010c324dd7ce102a67d000026",
        expected: &[0x80000002, 0x80000002, 0x0, 0x80000000],
    },
    Case {
        name: "nmacohhw_z",
        sr: 0,
        code: "3c601234606387653c80fedc60849abc3ca0ffff60a5fff010a3245c3cc0ffff60c6fff010c324dd7ce102a67d000026",
        expected: &[0x14c340, 0x14c340, 0x0, 0x40000000],
    },
];

const TRICORE: &[Case] = &[
    Case {
        name: "mul_u_rr",
        sr: 0,
        code: "73546820",
        expected: &[0xad05ebe8, 0x890f2a50],
    },
    Case {
        name: "mul_rr",
        sr: 0,
        code: "73546a20",
        expected: &[0xad05ebe8, 0x86a1c9],
    },
    Case {
        name: "mul_u_rc",
        sr: 0,
        code: "53b45a20",
        expected: &[0xa1907da5, 0xe5],
    },
    Case {
        name: "mul_rc",
        sr: 0,
        code: "53b47a20",
        expected: &[0x49f49fa5, 0x27],
    },
    Case {
        name: "madd_u_rr",
        sr: 0,
        code: "03546826",
        expected: &[0xbe16fcf9, 0xab314c72],
    },
    Case {
        name: "madd_rr",
        sr: 0,
        code: "03546a26",
        expected: &[0xbe16fcf9, 0x22a8c3eb],
    },
    Case {
        name: "msub_u_rr",
        sr: 0,
        code: "23546826",
        expected: &[0x640b2529, 0x9912f7d1],
    },
    Case {
        name: "msub_rr",
        sr: 0,
        code: "23546a26",
        expected: &[0x640b2529, 0x219b8058],
    },
    Case {
        name: "or_ge",
        sr: 0,
        code: "0b54b022",
        expected: &[0x54, 0x0],
    },
    Case {
        name: "or_lt",
        sr: 0,
        code: "0b549022",
        expected: &[0x55, 0x0],
    },
    Case {
        name: "or_lt_u",
        sr: 0,
        code: "0b54a022",
        expected: &[0x55, 0x0],
    },
    Case {
        name: "or_ne",
        sr: 0,
        code: "0b548022",
        expected: &[0x55, 0x0],
    },
    Case {
        name: "shuffle_bswap",
        sr: 0,
        code: "8fb4e120",
        expected: &[0xefcdab89, 0x0],
    },
    Case {
        name: "shuffle_reflect",
        sr: 0,
        code: "8f44fe20",
        expected: &[0x91d5b3f7, 0x0],
    },
];

/// A row that needs no status register.
const fn row(name: &'static str, code: &'static str, expected: &'static [u64]) -> Case {
    Case {
        name,
        sr: 0,
        code,
        expected,
    }
}

/// The `.q` and `.h` products, with values measured in `qemu-system-tricore -cpu tc37x`. The
/// suffix is the result width, the operand halves and the shift `n`. Where `msub.q` with a
/// D[c] result shifts a fraction out, QEMU rounds the product up and the spec truncates it, so
/// those rows load operands whose product has no fraction.
const TRICORE_FRACTIONS: &[Case] = &[
    row("mul_q_d_1", "93540920", &[0x10d4393, 0x0]),
    row("mul_q_u_0", "93540020", &[0x86f809, 0x0]),
    row("mul_q_l_1", "93540520", &[0x40298765, 0x0]),
    row("mul_q_uu_1", "93541120", &[0x10df1e8, 0x0]),
    row("mul_q_ll_0", "93541420", &[0xd92ebe8, 0x0]),
    row("mulr_q_uu_0", "93541820", &[0x870000, 0x0]),
    row("mulr_q_ll_1", "93541d20", &[0x1b260000, 0x0]),
    row("madd_q_uu_1", "43541126", &[0x121f02f9, 0x0]),
    row("madds_q_ll_0", "43549426", &[0x1ea3fcf9, 0x0]),
    row("madd_q_e_uu_1", "43547126", &[0x2f91111, 0x22222330]),
    row("madd_q_e_ll_0", "43547426", &[0xfcf91111, 0x22222fb4]),
    row("maddr_q_uu_0", "43541826", &[0x11980000, 0x0]),
    row("maddr_q_ll_1", "43541d26", &[0x2c370000, 0x0]),
    row("msub_q_uu_0", "63541026", &[0x108a181d, 0x0]),
    row("msubs_q_ll_1", "63549526", &[0xf5eb3941, 0x0]),
    row("msub_q_e_ll_1", "63547526", &[0x39411111, 0x222206fc]),
    row("msubr_q_uu_1", "63541926", &[0x10030000, 0x0]),
    row("msubr_q_ll_0", "63541c26", &[0x37e0000, 0x0]),
    row("mul_h_e_ul_0", "b3546020", &[0xd92ebe8, 0x86f8f4]),
    row("mul_h_e_lu_1", "b3546520", &[0x7236c8, 0x4029f710]),
    row("mul_h_e_ll_0", "b3546820", &[0xd92ebe8, 0x2014fb88]),
    row("mul_h_e_uu_1", "b3546d20", &[0x10df1e8, 0x7236c8]),
    row("mulr_h_ul_1", "b3543120", &[0x10e1b26, 0x0]),
    row("mulr_h_lu_0", "b3543420", &[0x20150039, 0x0]),
    row("mulr_h_ll_1", "b3543920", &[0x402a1b26, 0x0]),
    row("mulr_h_uu_0", "b3543c20", &[0x390087, 0x0]),
    row("mulm_h_e_ul_1", "b3547120", &[0xc9b80000, 0x1c33]),
    row("mulm_h_e_ll_0", "b3547820", &[0xe7700000, 0x2da7]),
    row("madd_h_e_ul_1", "83546126", &[0x2c36e8e1, 0x2330140a]),
    row("msub_h_e_lu_0", "a3546426", &[0x10d7f5ad, 0x20d269a]),
    row("maddsu_h_e_ll_1", "c3546926", &[0xf5eb3941, 0x624c1932]),
    row("msubad_h_e_uu_0", "e3546c26", &[0x11980a05, 0x21e906be]),
    row("maddr_h_ul_1", "83543126", &[0x121f2c37, 0x0]),
    row("maddr_h_lu_0", "83543426", &[0x3126114a, 0x0]),
    row("maddr_h_ll_1", "83543926", &[0x513b2c37, 0x0]),
    row("maddr_h_uu_0", "83543c26", &[0x114a1198, 0x0]),
    row("maddr_h_e_ul_1", "43547926", &[0x23302c37, 0x0]),
    row("maddrs_h_ll_0", "8354b826", &[0x31261ea4, 0x0]),
    row("msubr_h_ul_1", "a3543126", &[0x1003f5eb, 0x0]),
    row("msubr_h_uu_0", "a3543c26", &[0x10d8108a, 0x0]),
    row("msubrs_h_ll_1", "a354b926", &[0xd0e7f5eb, 0x0]),
    row("msubr_h_e_ul_0", "63547826", &[0x219b037e, 0x0]),
    row("maddsur_h_lu_1", "c3543526", &[0x513b109f, 0x0]),
    row("msubadr_h_ul_0", "e3543026", &[0x108a1ea4, 0x0]),
    row("maddm_h_e_ul_0", "83547026", &[0xf5ed1111, 0x2222303b]),
    row("maddm_h_e_lu_1", "83547526", &[0x3ee91111, 0x222262be]),
    row("msubm_h_e_ll_0", "a3547826", &[0x29a11111, 0x2221f47a]),
    row("msubms_h_e_uu_1", "a354fd26", &[0xe8611111, 0x222220a1]),
    row("maddsum_h_e_lu_0", "c3547426", &[0xf1351111, 0x222241fd]),
    row("msubadm_h_e_ul_1", "e3547126", &[0xf6f91111, 0x22223c39]),
    row("msub_q_d_u", "7b4023497b40655763540126", &[0x76912ef1, 0x0]),
    row("msub_q_d_l", "7b40234963540426", &[0xf34c7a31, 0x0]),
    row("msub_q_d_d", "7b4023497b40655763540926", &[0x76912ef1, 0x0]),
    row(
        "msubs_q_d_u",
        "7b4023497b40655763548126",
        &[0x76912ef1, 0x0],
    ),
    row("msubs_q_d_l", "7b40234963548426", &[0xf34c7a31, 0x0]),
    row(
        "msubs_q_d_d",
        "7b4023497b40655763548926",
        &[0x76912ef1, 0x0],
    ),
];
