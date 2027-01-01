//! m68k instructions whose p-code disagreed with the hardware
//! (`scripts/sleigh/apply_68000_integer_and_fpu_semantics.py`), and their
//! neighbouring values.
//!
//! The code bytes come from `m68k-linux-gnu-as -m68040` and the expected
//! `D0`..`D7` from running the same snippets on `qemu-m68k` 8.2.2, except the
//! rows marked as following the manual. The snippets start with every register,
//! the memory at `DATA` and the condition codes zero.

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::{MachineState, TaintSource};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const LANGUAGE: &str = "68000:BE:32:default";
const CODE: u64 = 0x1000;
const DATA: u64 = 0x50_0000;

struct Case {
    name: &'static str,
    code: &'static str,
    d: [u32; 8],
}

/// A machine about to run `code`, and the address after it.
fn machine(code: &str) -> (Emulator, u64) {
    let mut code: Vec<u8> = (0..code.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&code[i..i + 2], 16).unwrap())
        .collect();
    let end = CODE + code.len() as u64;
    // bra.s to itself, where the run stops.
    code.extend_from_slice(&[0x60, 0xfe]);
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.clone()))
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
        .arch_spec(LANGUAGE)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(LANGUAGE, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(1000));
    let ram = emu.state.ram_space();
    emu.state.page_map.map_region(CODE, 0x1000, prot::RWX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    emu.state.write_space(ram, CODE, &code).unwrap();
    emu.pc = CODE;
    (emu, end)
}

fn run(case: &Case) -> Result<[u32; 8], String> {
    let (mut emu, end) = machine(case.code);
    let outcome = emu.run_until_pc(end).map_err(|e| format!("{e:#}"))?;
    if emu.pc != end {
        return Err(format!("stopped at {:#x}: {outcome:?}", emu.pc));
    }
    let mut d = [0u32; 8];
    for (n, value) in d.iter_mut().enumerate() {
        *value = emu
            .read_register_u64(&format!("D{n}"))
            .map_err(|e| e.to_string())? as u32;
    }
    Ok(d)
}

#[test]
fn m68k_instructions_match_the_hardware() {
    let wrong: Vec<String> = CASES
        .iter()
        .filter_map(|case| {
            let got = run(case);
            (got != Ok(case.d)).then(|| match got {
                Ok(got) => format!("{}: got {got:x?}, expected {:x?}", case.name, case.d),
                Err(error) => format!("{}: {error}", case.name),
            })
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} rows wrong:\n{}",
        wrong.len(),
        CASES.len(),
        wrong.join("\n")
    );
}

/// The space and offset of register `name`.
fn storage(emu: &Emulator, name: &str) -> (u64, u64) {
    let mut registers = emu.register_map.iter();
    let found = registers.find(|(register, _)| register.eq_ignore_ascii_case(name));
    let &(space, offset, _) = found.expect(name).1;
    (space, offset)
}

fn taint_source(emu: &mut Emulator, label: &str) -> u32 {
    emu.taint.add_source(TaintSource {
        label: label.into(),
        pc: 0,
        addr: 0,
        len: 1,
    })
}

/// `FMOVEM.X` moves the two parts of a register to the parts of its memory
/// format and back, with their shadow; the two bytes between them are zero.
/// A tainted store gives every byte the labels of the whole value.
#[test]
fn saving_and_restoring_a_float_register_keeps_the_shadow_of_each_part() {
    for mode in [ShadowMode::Symbolic, ShadowMode::Taint] {
        // lea 0x500040,a0 ; fmovem.x fp0-fp1,-(a0) ; fmovem.x (a0)+,fp2-fp3
        let (mut emu, end) = machine("41f900500040f220e003f218d030");
        emu.set_shadow_mode(mode);
        let source = |emu: &mut Emulator, label: &str, bits| match mode {
            ShadowMode::Taint => taint_source(emu, label),
            _ => emu.solver.register_var(label.into(), bits),
        };
        let exponent = source(&mut emu, "exponent", 16);
        let mantissa = source(&mut emu, "mantissa", 64);
        let (space, fp0) = storage(&emu, "FP0");
        let (_, fp2) = storage(&emu, "FP2");
        let bytes = [0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        emu.state.write_space(space, fp0, &bytes).unwrap();
        for at in 0..10 {
            let node = if at < 2 { exponent } else { mantissa };
            emu.state.set_shadow_memory(space, fp0 + at, node);
        }
        // What the memory held before the save is gone.
        let ram = emu.state.ram_space();
        let old = source(&mut emu, "old", 192);
        for at in 0..24 {
            emu.state.set_shadow_memory(ram, DATA + 0x28 + at, old);
        }
        emu.run_until_pc(end).unwrap();
        assert_eq!(emu.pc, end);

        assert_eq!(emu.state.read_space(space, fp2, 10).unwrap(), bytes);
        let saved = emu.state.read_space(ram, DATA + 0x28, 12).unwrap();
        assert_eq!(saved, [0x40, 1, 0, 0, 2, 3, 4, 5, 6, 7, 8, 9]);
        let shadow = |emu: &Emulator, space, at, len| -> Vec<Option<u32>> {
            let byte = |i| emu.state.get_shadow_memory(space, at + i);
            (0..len).map(byte).collect()
        };
        let in_memory = shadow(&emu, ram, DATA + 0x28, 12);
        let restored = shadow(&emu, space, fp2, 10);
        if mode == ShadowMode::Symbolic {
            let (e, m) = (Some(exponent), Some(mantissa));
            assert_eq!(in_memory, [e, e, None, None, m, m, m, m, m, m, m, m]);
            assert_eq!(restored, [e, e, m, m, m, m, m, m, m, m]);
        } else {
            for set in in_memory.into_iter().chain(restored) {
                let labels = emu.taint.labels(set.expect("tainted"));
                assert_eq!(labels, ["exponent", "mantissa"]);
            }
        }
        let dropped = &emu.metrics.shadow_dependencies_dropped;
        assert!(dropped.is_empty(), "{mode:?}: {dropped:?}");
    }
}

/// The quotient depends on the operands of the divide, and so does a branch on
/// it: `divsl.l d1,d2:d0 ; tst.l d0 ; beq.s .+4 ; nop ; nop` with D0 shadowed.
#[test]
fn a_quotient_keeps_the_dependency_on_its_operands() {
    for mode in [ShadowMode::Taint, ShadowMode::Symbolic] {
        let (mut emu, end) = machine("4c4108024a8067024e714e71");
        emu.set_shadow_mode(mode);
        emu.write_register_u64("D0", 45).unwrap();
        emu.write_register_u64("D1", 7).unwrap();
        let source = if mode == ShadowMode::Taint {
            taint_source(&mut emu, "d0")
        } else {
            emu.solver.register_var("d0".into(), 32)
        };
        let (space, d0) = storage(&emu, "D0");
        for at in 0..4 {
            emu.state.set_shadow_memory(space, d0 + at, source);
        }
        let outcome = emu.run_until_pc(end).unwrap();
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_eq!(emu.read_register_u64("D0").unwrap(), 6);
        assert_eq!(emu.read_register_u64("D2").unwrap(), 3);
        if mode == ShadowMode::Taint {
            for register in ["D0", "D2"] {
                let set = emu.register_taint(register).expect(register);
                assert_eq!(emu.taint.labels(set), ["d0"]);
            }
        } else {
            let events = emu.sym_events.iter();
            let branches = events.filter(|event| event.condition_node.is_some());
            assert_eq!(branches.count(), 1, "the branch on the quotient");
        }
        let dropped = &emu.metrics.shadow_dependencies_dropped;
        assert!(dropped.is_empty(), "{mode:?}: {dropped:?}");
    }
}

const CASES: &[Case] = &[
    Case {
        name: "cmp_leaves_x_set",
        code: "44fc001070010c800000000242c1",
        d: [0x1, 0x19, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "cmpi_leaves_x_clear",
        code: "70010c40000242c1",
        d: [0x1, 0x9, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "cmpa_leaves_x_set",
        code: "44fc0010207c00000005b0fc000642c1",
        d: [0x0, 0x19, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "cmpm_leaves_x_clear",
        code: "41f90050000020bc0001000243e8000244fc0000b34842c1",
        d: [0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "lsl_clears_v",
        code: "203c40000000e38842c1243c80000001e28a42c3",
        d: [0x80000000, 0x8, 0x40000000, 0x11, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "asl_sets_v_when_the_sign_changes_on_the_way",
        code: "7040e50042c1243c000000c0e30242c3283c0000a000e54442c5",
        d: [0x0, 0x17, 0x80, 0x19, 0x8000, 0xa, 0x0, 0x0],
    },
    Case {
        name: "asl_counts_past_the_width",
        code: "70017428e5a042c176ff7808e92342c57c00e92642c7",
        d: [0x0, 0x6, 0x28, 0xffffff00, 0x8, 0x17, 0x0, 0x4],
    },
    Case {
        name: "asr_takes_c_from_the_sign_past_the_width",
        code: "203c000000807211e22042c2263c000080007821e86342c5",
        d: [0xff, 0x11, 0x19, 0xffff, 0x21, 0x19, 0x0, 0x0],
    },
    Case {
        name: "rotate_by_zero_clears_c",
        code: "203c80000001720044fc0011e3b842c244fc0001e2b842c3",
        d: [0x80000001, 0x0, 0x18, 0x8, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "rotate_counts_past_the_width",
        code: "2a3c0000ff807821e8bd42c02c3c000080017810e97e42c12e3c000000817809e83f42c2783f7612\
                e93b",
        d: [0x0, 0x9, 0x9, 0x9, 0x3f, 0x7fc0, 0x8001, 0xc0],
    },
    Case {
        name: "roxl_counts_modulo_width_plus_one",
        code: "700a223c0000009644fc0010e13142c27021263c8000000344fc0010e1b342c470112a3c00008001\
                44fc0010e17542c670232e3c40000001e1b7",
        d: [0x23, 0x2d, 0x11, 0x80000003, 0x19, 0x8001, 0x19, 0x6],
    },
    Case {
        name: "roxr_counts_modulo_width_plus_one",
        code: "7014223c000009a544fc0010e07142c27028263c8000000344fc0010e0b342c470092a3c00000081\
                44fc0010e03542c6",
        d: [0x9, 0x6134, 0x11, 0xf000000, 0x0, 0x81, 0x19, 0x0],
    },
    Case {
        name: "addx_updates_x",
        code: "7200740144fc0010d38242c378ff7a0144fc0000d90542c6",
        d: [0x0, 0x2, 0x1, 0x0, 0xffffff00, 0x1, 0x11, 0x0],
    },
    Case {
        name: "subx_overflow_includes_the_borrow",
        code: "223c80000000740044fc0010938242c3283c000000807a7f44fc0010990542c670057e0544fc0010\
                914742c7",
        d: [0xffff, 0x7fffffff, 0x0, 0x2, 0x0, 0x7f, 0x2, 0x19],
    },
    Case {
        name: "negx_borrow_and_overflow",
        code: "700044fc0010408042c1243c8000000044fc0010408242c3787f44fc0010400442c52c3c00008000\
                44fc0000404642c7",
        d: [0xffffffff, 0x19, 0x7fffffff, 0x11, 0x80, 0x19, 0x8000, 0x1b],
    },
    Case {
        name: "mul_long_sets_v_when_it_does_not_fit",
        code: "203c00010000223c000100004c00100042c2263c000080004c00380042c47afd4c3c580000000007\
                42c6",
        d: [0x10000, 0x0, 0x6, 0x80000000, 0xa, 0xffffffeb, 0x8, 0x0],
    },
    Case {
        name: "divw_overflow_leaves_the_destination",
        code: "223c00ff0000740282c242c3028300000013283c400000007aff89c542c6028600000013709c81fc\
                000742c7",
        d: [
            0xfffefff2, 0xff0000, 0x2, 0x2, 0x40000000, 0xffffffff, 0x2, 0x8,
        ],
    },
    Case {
        name: "divw_quotient_flags",
        code: "203c0001234580fc000242c1243c0001000084fc000142c3028300000013283cfff9e58089fc0007\
                42c5028500000013",
        d: [0x191a2, 0x8, 0x10000, 0x2, 0xfff9e580, 0x2, 0x0, 0x0],
    },
    Case {
        name: "divl_remainder_forms",
        code: "203cfff0bdbd72ff74094c41080242c3789c7a094c7c48050000000742c6",
        d: [
            0xf4243, 0xffffffff, 0x0, 0x0, 0xfffffff2, 0xfffffffe, 0x8, 0x0,
        ],
    },
    Case {
        name: "divl_64_by_32_unsigned",
        code: "700572074c7c14000000000342c27601283c800000004c7c44030000000342c5",
        d: [0x5, 0x7, 0x2, 0x0, 0x80000000, 0x8, 0x0, 0x0],
    },
    Case {
        name: "divl_64_by_32_signed",
        code: "7000223c800000004c7c1c000000000342c202820000001376ff789c4c7c4c030000000742c57c01\
                7e004c7c7c060000000142c0028000000013",
        d: [0x2, 0x2aaaaaaa, 0x0, 0xfffffffe, 0xfffffff2, 0x8, 0x1, 0x0],
    },
    Case {
        name: "bfset_bfclr_bfchg_in_a_register",
        code: "7000eec0020842c174ffecc2010c42c3283c12345678eac4070842c5",
        d: [0xff0000, 0x4, 0xf000ffff, 0x8, 0xe2345677, 0x8, 0x0, 0x0],
    },
    Case {
        name: "bitfield_register_offset_and_width_wrap",
        code: "203c1234567872287400e9c0386272fc7428ebc0486242c5721c740ce9c06862e8c0084442c7",
        d: [
            0x12345678, 0x1c, 0xc, 0x34567812, 0xffffff81, 0x8, 0x812, 0x8,
        ],
    },
    Case {
        name: "bfins_in_a_register_wraps",
        code: "203c11111111223c00000abc743cefc0188c42c37800efc0410842c5",
        d: [0xb001111a, 0xabc, 0x3c, 0x8, 0x0, 0x4, 0x0, 0x0],
    },
    Case {
        name: "bfffo_adds_the_offset",
        code: "203c00010000edc0121042c2edc035087828edc0591078e2edc0690042c7",
        d: [0x10000, 0xf, 0x0, 0x1c, 0xffffffe2, 0xf, 0xf, 0x0],
    },
    Case {
        name: "bitfield_memory_signed_offset",
        code: "41f90050000020bc12345678217c9abcdef00004217c0f1e2d3c000843e8000470ece9d1181042c2\
                7023ebd13809edd1480270ffedd1580ce8d100c742c6e9e871080004",
        d: [0xffffffff, 0x4567, 0x0, 0xf1, 0x24, 0x0, 0x8, 0xab],
    },
    Case {
        name: "bitfield_memory_fifth_byte",
        code: "41f90050000020bc12345678217c9abcdef00004217c0f1e2d3c0008e9d001c07206741eebd03862\
                283c55aa33ccefd0414042c52c102e280004",
        d: [
            0x1a2b3c4d, 0x6, 0x1e, 0xe3456789, 0x55aa33cc, 0x0, 0x12ad519e, 0x62bcdef0,
        ],
    },
    Case {
        name: "bitfield_memory_modify",
        code: "41f90050000020bc12345678217c9abcdef00004217c0f1e2d3c0008eed0078642c0ecd0024d42c1\
                74fdeae80887000442c328102a2800047c03efe8634300082e280008",
        d: [
            0x0, 0x0, 0xfffffffd, 0x0, 0x1200027c, 0xabcdef0, 0x3, 0xf1b2d3c,
        ],
    },
    Case {
        name: "memory_indirect_pre_and_post_indexed",
        code: "41f90050000020bc00500010217c005000200004217c000001000010217c000002000014217c0000\
                03000020217c000004000024720124301d1526301d1128301d1600042a301d1200042c301d250000\
                2e301d210000",
        d: [0x0, 0x1, 0x200, 0x300, 0x0, 0x400, 0x200, 0x300],
    },
    Case {
        name: "fpu_conditions_f_to_oge",
        code: "7000f20088007400f2420000e38c0282000000018882203c01000000f20088007400f2420000e38c\
                0282000000018882203c04000000f20088007400f2420000e38c0282000000018882203c05000000\
                f20088007400f2420000e38c0282000000018882203c08000000f20088007400f2420000e38c0282\
                000000018882203c09000000f20088007400f2420000e38c0282000000018882203c0c000000f200\
                88007400f2420000e38c0282000000018882203c0d000000f20088007400f2420000e38c02820000\
                000188827000f20088007400f2420001e38d0282000000018a82203c01000000f20088007400f242\
                0001e38d0282000000018a82203c04000000f20088007400f2420001e38d0282000000018a82203c\
                05000000f20088007400f2420001e38d0282000000018a82203c08000000f20088007400f2420001\
                e38d0282000000018a82203c09000000f20088007400f2420001e38d0282000000018a82203c0c00\
                0000f20088007400f2420001e38d0282000000018a82203c0d000000f20088007400f2420001e38d\
                0282000000018a827000f20088007400f2420002e38e0282000000018c82203c01000000f2008800\
                7400f2420002e38e0282000000018c82203c04000000f20088007400f2420002e38e028200000001\
                8c82203c05000000f20088007400f2420002e38e0282000000018c82203c08000000f20088007400\
                f2420002e38e0282000000018c82203c09000000f20088007400f2420002e38e0282000000018c82\
                203c0c000000f20088007400f2420002e38e0282000000018c82203c0d000000f20088007400f242\
                0002e38e0282000000018c827000f20088007400f2420003e38f0282000000018e82203c01000000\
                f20088007400f2420003e38f0282000000018e82203c04000000f20088007400f2420003e38f0282\
                000000018e82203c05000000f20088007400f2420003e38f0282000000018e82203c08000000f200\
                88007400f2420003e38f0282000000018e82203c09000000f20088007400f2420003e38f02820000\
                00018e82203c0c000000f20088007400f2420003e38f0282000000018e82203c0d000000f2008800\
                7400f2420003e38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x0, 0x33, 0x80, 0xb3],
    },
    Case {
        name: "fpu_conditions_olt_to_or",
        code: "7000f20088007400f2420004e38c0282000000018882203c01000000f20088007400f2420004e38c\
                0282000000018882203c04000000f20088007400f2420004e38c0282000000018882203c05000000\
                f20088007400f2420004e38c0282000000018882203c08000000f20088007400f2420004e38c0282\
                000000018882203c09000000f20088007400f2420004e38c0282000000018882203c0c000000f200\
                88007400f2420004e38c0282000000018882203c0d000000f20088007400f2420004e38c02820000\
                000188827000f20088007400f2420005e38d0282000000018a82203c01000000f20088007400f242\
                0005e38d0282000000018a82203c04000000f20088007400f2420005e38d0282000000018a82203c\
                05000000f20088007400f2420005e38d0282000000018a82203c08000000f20088007400f2420005\
                e38d0282000000018a82203c09000000f20088007400f2420005e38d0282000000018a82203c0c00\
                0000f20088007400f2420005e38d0282000000018a82203c0d000000f20088007400f2420005e38d\
                0282000000018a827000f20088007400f2420006e38e0282000000018c82203c01000000f2008800\
                7400f2420006e38e0282000000018c82203c04000000f20088007400f2420006e38e028200000001\
                8c82203c05000000f20088007400f2420006e38e0282000000018c82203c08000000f20088007400\
                f2420006e38e0282000000018c82203c09000000f20088007400f2420006e38e0282000000018c82\
                203c0c000000f20088007400f2420006e38e0282000000018c82203c0d000000f20088007400f242\
                0006e38e0282000000018c827000f20088007400f2420007e38f0282000000018e82203c01000000\
                f20088007400f2420007e38f0282000000018e82203c04000000f20088007400f2420007e38f0282\
                000000018e82203c05000000f20088007400f2420007e38f0282000000018e82203c08000000f200\
                88007400f2420007e38f0282000000018e82203c09000000f20088007400f2420007e38f02820000\
                00018e82203c0c000000f20088007400f2420007e38f0282000000018e82203c0d000000f2008800\
                7400f2420007e38f0282000000018e82",
        d: [0xd000000, 0x0, 0x0, 0x0, 0x8, 0x3b, 0x88, 0xaa],
    },
    Case {
        name: "fpu_conditions_un_to_uge",
        code: "7000f20088007400f2420008e38c0282000000018882203c01000000f20088007400f2420008e38c\
                0282000000018882203c04000000f20088007400f2420008e38c0282000000018882203c05000000\
                f20088007400f2420008e38c0282000000018882203c08000000f20088007400f2420008e38c0282\
                000000018882203c09000000f20088007400f2420008e38c0282000000018882203c0c000000f200\
                88007400f2420008e38c0282000000018882203c0d000000f20088007400f2420008e38c02820000\
                000188827000f20088007400f2420009e38d0282000000018a82203c01000000f20088007400f242\
                0009e38d0282000000018a82203c04000000f20088007400f2420009e38d0282000000018a82203c\
                05000000f20088007400f2420009e38d0282000000018a82203c08000000f20088007400f2420009\
                e38d0282000000018a82203c09000000f20088007400f2420009e38d0282000000018a82203c0c00\
                0000f20088007400f2420009e38d0282000000018a82203c0d000000f20088007400f2420009e38d\
                0282000000018a827000f20088007400f242000ae38e0282000000018c82203c01000000f2008800\
                7400f242000ae38e0282000000018c82203c04000000f20088007400f242000ae38e028200000001\
                8c82203c05000000f20088007400f242000ae38e0282000000018c82203c08000000f20088007400\
                f242000ae38e0282000000018c82203c09000000f20088007400f242000ae38e0282000000018c82\
                203c0c000000f20088007400f242000ae38e0282000000018c82203c0d000000f20088007400f242\
                000ae38e0282000000018c827000f20088007400f242000be38f0282000000018e82203c01000000\
                f20088007400f242000be38f0282000000018e82203c04000000f20088007400f242000be38f0282\
                000000018e82203c05000000f20088007400f242000be38f0282000000018e82203c08000000f200\
                88007400f242000be38f0282000000018e82203c09000000f20088007400f242000be38f02820000\
                00018e82203c0c000000f20088007400f242000be38f0282000000018e82203c0d000000f2008800\
                7400f242000be38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x55, 0x77, 0xd5, 0xf7],
    },
    Case {
        name: "fpu_conditions_ult_to_t",
        code: "7000f20088007400f242000ce38c0282000000018882203c01000000f20088007400f242000ce38c\
                0282000000018882203c04000000f20088007400f242000ce38c0282000000018882203c05000000\
                f20088007400f242000ce38c0282000000018882203c08000000f20088007400f242000ce38c0282\
                000000018882203c09000000f20088007400f242000ce38c0282000000018882203c0c000000f200\
                88007400f242000ce38c0282000000018882203c0d000000f20088007400f242000ce38c02820000\
                000188827000f20088007400f242000de38d0282000000018a82203c01000000f20088007400f242\
                000de38d0282000000018a82203c04000000f20088007400f242000de38d0282000000018a82203c\
                05000000f20088007400f242000de38d0282000000018a82203c08000000f20088007400f242000d\
                e38d0282000000018a82203c09000000f20088007400f242000de38d0282000000018a82203c0c00\
                0000f20088007400f242000de38d0282000000018a82203c0d000000f20088007400f242000de38d\
                0282000000018a827000f20088007400f242000ee38e0282000000018c82203c01000000f2008800\
                7400f242000ee38e0282000000018c82203c04000000f20088007400f242000ee38e028200000001\
                8c82203c05000000f20088007400f242000ee38e0282000000018c82203c08000000f20088007400\
                f242000ee38e0282000000018c82203c09000000f20088007400f242000ee38e0282000000018c82\
                203c0c000000f20088007400f242000ee38e0282000000018c82203c0d000000f20088007400f242\
                000ee38e0282000000018c827000f20088007400f242000fe38f0282000000018e82203c01000000\
                f20088007400f242000fe38f0282000000018e82203c04000000f20088007400f242000fe38f0282\
                000000018e82203c05000000f20088007400f242000fe38f0282000000018e82203c08000000f200\
                88007400f242000fe38f0282000000018e82203c09000000f20088007400f242000fe38f02820000\
                00018e82203c0c000000f20088007400f242000fe38f0282000000018e82203c0d000000f2008800\
                7400f242000fe38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x5d, 0x7f, 0xcc, 0xff],
    },
    Case {
        name: "fpu_conditions_sf_to_ge",
        code: "7000f20088007400f2420010e38c0282000000018882203c01000000f20088007400f2420010e38c\
                0282000000018882203c04000000f20088007400f2420010e38c0282000000018882203c05000000\
                f20088007400f2420010e38c0282000000018882203c08000000f20088007400f2420010e38c0282\
                000000018882203c09000000f20088007400f2420010e38c0282000000018882203c0c000000f200\
                88007400f2420010e38c0282000000018882203c0d000000f20088007400f2420010e38c02820000\
                000188827000f20088007400f2420011e38d0282000000018a82203c01000000f20088007400f242\
                0011e38d0282000000018a82203c04000000f20088007400f2420011e38d0282000000018a82203c\
                05000000f20088007400f2420011e38d0282000000018a82203c08000000f20088007400f2420011\
                e38d0282000000018a82203c09000000f20088007400f2420011e38d0282000000018a82203c0c00\
                0000f20088007400f2420011e38d0282000000018a82203c0d000000f20088007400f2420011e38d\
                0282000000018a827000f20088007400f2420012e38e0282000000018c82203c01000000f2008800\
                7400f2420012e38e0282000000018c82203c04000000f20088007400f2420012e38e028200000001\
                8c82203c05000000f20088007400f2420012e38e0282000000018c82203c08000000f20088007400\
                f2420012e38e0282000000018c82203c09000000f20088007400f2420012e38e0282000000018c82\
                203c0c000000f20088007400f2420012e38e0282000000018c82203c0d000000f20088007400f242\
                0012e38e0282000000018c827000f20088007400f2420013e38f0282000000018e82203c01000000\
                f20088007400f2420013e38f0282000000018e82203c04000000f20088007400f2420013e38f0282\
                000000018e82203c05000000f20088007400f2420013e38f0282000000018e82203c08000000f200\
                88007400f2420013e38f0282000000018e82203c09000000f20088007400f2420013e38f02820000\
                00018e82203c0c000000f20088007400f2420013e38f0282000000018e82203c0d000000f2008800\
                7400f2420013e38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x0, 0x33, 0x80, 0xb3],
    },
    Case {
        name: "fpu_conditions_lt_to_gle",
        code: "7000f20088007400f2420014e38c0282000000018882203c01000000f20088007400f2420014e38c\
                0282000000018882203c04000000f20088007400f2420014e38c0282000000018882203c05000000\
                f20088007400f2420014e38c0282000000018882203c08000000f20088007400f2420014e38c0282\
                000000018882203c09000000f20088007400f2420014e38c0282000000018882203c0c000000f200\
                88007400f2420014e38c0282000000018882203c0d000000f20088007400f2420014e38c02820000\
                000188827000f20088007400f2420015e38d0282000000018a82203c01000000f20088007400f242\
                0015e38d0282000000018a82203c04000000f20088007400f2420015e38d0282000000018a82203c\
                05000000f20088007400f2420015e38d0282000000018a82203c08000000f20088007400f2420015\
                e38d0282000000018a82203c09000000f20088007400f2420015e38d0282000000018a82203c0c00\
                0000f20088007400f2420015e38d0282000000018a82203c0d000000f20088007400f2420015e38d\
                0282000000018a827000f20088007400f2420016e38e0282000000018c82203c01000000f2008800\
                7400f2420016e38e0282000000018c82203c04000000f20088007400f2420016e38e028200000001\
                8c82203c05000000f20088007400f2420016e38e0282000000018c82203c08000000f20088007400\
                f2420016e38e0282000000018c82203c09000000f20088007400f2420016e38e0282000000018c82\
                203c0c000000f20088007400f2420016e38e0282000000018c82203c0d000000f20088007400f242\
                0016e38e0282000000018c827000f20088007400f2420017e38f0282000000018e82203c01000000\
                f20088007400f2420017e38f0282000000018e82203c04000000f20088007400f2420017e38f0282\
                000000018e82203c05000000f20088007400f2420017e38f0282000000018e82203c08000000f200\
                88007400f2420017e38f0282000000018e82203c09000000f20088007400f2420017e38f02820000\
                00018e82203c0c000000f20088007400f2420017e38f0282000000018e82203c0d000000f2008800\
                7400f2420017e38f0282000000018e82",
        d: [0xd000000, 0x0, 0x0, 0x0, 0x8, 0x3b, 0x88, 0xaa],
    },
    Case {
        name: "fpu_conditions_ngle_to_nlt",
        code: "7000f20088007400f2420018e38c0282000000018882203c01000000f20088007400f2420018e38c\
                0282000000018882203c04000000f20088007400f2420018e38c0282000000018882203c05000000\
                f20088007400f2420018e38c0282000000018882203c08000000f20088007400f2420018e38c0282\
                000000018882203c09000000f20088007400f2420018e38c0282000000018882203c0c000000f200\
                88007400f2420018e38c0282000000018882203c0d000000f20088007400f2420018e38c02820000\
                000188827000f20088007400f2420019e38d0282000000018a82203c01000000f20088007400f242\
                0019e38d0282000000018a82203c04000000f20088007400f2420019e38d0282000000018a82203c\
                05000000f20088007400f2420019e38d0282000000018a82203c08000000f20088007400f2420019\
                e38d0282000000018a82203c09000000f20088007400f2420019e38d0282000000018a82203c0c00\
                0000f20088007400f2420019e38d0282000000018a82203c0d000000f20088007400f2420019e38d\
                0282000000018a827000f20088007400f242001ae38e0282000000018c82203c01000000f2008800\
                7400f242001ae38e0282000000018c82203c04000000f20088007400f242001ae38e028200000001\
                8c82203c05000000f20088007400f242001ae38e0282000000018c82203c08000000f20088007400\
                f242001ae38e0282000000018c82203c09000000f20088007400f242001ae38e0282000000018c82\
                203c0c000000f20088007400f242001ae38e0282000000018c82203c0d000000f20088007400f242\
                001ae38e0282000000018c827000f20088007400f242001be38f0282000000018e82203c01000000\
                f20088007400f242001be38f0282000000018e82203c04000000f20088007400f242001be38f0282\
                000000018e82203c05000000f20088007400f242001be38f0282000000018e82203c08000000f200\
                88007400f242001be38f0282000000018e82203c09000000f20088007400f242001be38f02820000\
                00018e82203c0c000000f20088007400f242001be38f0282000000018e82203c0d000000f2008800\
                7400f242001be38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x55, 0x77, 0xd5, 0xf7],
    },
    Case {
        name: "fpu_conditions_nge_to_st",
        code: "7000f20088007400f242001ce38c0282000000018882203c01000000f20088007400f242001ce38c\
                0282000000018882203c04000000f20088007400f242001ce38c0282000000018882203c05000000\
                f20088007400f242001ce38c0282000000018882203c08000000f20088007400f242001ce38c0282\
                000000018882203c09000000f20088007400f242001ce38c0282000000018882203c0c000000f200\
                88007400f242001ce38c0282000000018882203c0d000000f20088007400f242001ce38c02820000\
                000188827000f20088007400f242001de38d0282000000018a82203c01000000f20088007400f242\
                001de38d0282000000018a82203c04000000f20088007400f242001de38d0282000000018a82203c\
                05000000f20088007400f242001de38d0282000000018a82203c08000000f20088007400f242001d\
                e38d0282000000018a82203c09000000f20088007400f242001de38d0282000000018a82203c0c00\
                0000f20088007400f242001de38d0282000000018a82203c0d000000f20088007400f242001de38d\
                0282000000018a827000f20088007400f242001ee38e0282000000018c82203c01000000f2008800\
                7400f242001ee38e0282000000018c82203c04000000f20088007400f242001ee38e028200000001\
                8c82203c05000000f20088007400f242001ee38e0282000000018c82203c08000000f20088007400\
                f242001ee38e0282000000018c82203c09000000f20088007400f242001ee38e0282000000018c82\
                203c0c000000f20088007400f242001ee38e0282000000018c82203c0d000000f20088007400f242\
                001ee38e0282000000018c827000f20088007400f242001fe38f0282000000018e82203c01000000\
                f20088007400f242001fe38f0282000000018e82203c04000000f20088007400f242001fe38f0282\
                000000018e82203c05000000f20088007400f242001fe38f0282000000018e82203c08000000f200\
                88007400f242001fe38f0282000000018e82203c09000000f20088007400f242001fe38f02820000\
                00018e82203c0c000000f20088007400f242001fe38f0282000000018e82203c0d000000f2008800\
                7400f242001fe38f0282000000018e82",
        d: [0xd000000, 0x0, 0x1, 0x0, 0x5d, 0x7f, 0xcc, 0xff],
    },
    Case {
        name: "testing_a_condition_leaves_the_codes",
        code: "7001f2004000f2004080f2000438f2440012f2450001f2460001",
        d: [0x1, 0x0, 0x0, 0x0, 0x0, 0xff, 0xff, 0x0],
    },
    Case {
        name: "arithmetic_sets_the_condition_codes",
        code: "70fff20040007000f2004080f200043af20000a2f201a80002810d000000f20000a8f202a8000282\
                0d000000f2000118f200091af203a80002830d000000f2000923f204a80002840d000000f20008a0\
                f205a80002850d000000f2000904f206a80002860d000000f23c4122fffffff9f207a80002870d00\
                0000",
        d: [
            0x0, 0x8000000, 0x4000000, 0x8000000, 0x0, 0x4000000, 0x0, 0x8000000,
        ],
    },
    // By the manual: FMOVE FPm,<ea> leaves the condition codes; qemu-m68k
    // 8.2.2 sets them from the value stored.
    Case {
        name: "stores_leave_the_condition_codes",
        code: "70fff20040007000f200408041f900500000f200043af2016400f202a80002820d000000f2107400\
                f203a80002830d000000f2106800f204a80002840d000000f2056000f206a80002860d000000f210\
                f080f207a80002870d000000",
        d: [
            0x0, 0xbf800000, 0x4000000, 0x4000000, 0x4000000, 0xffffffff, 0x4000000, 0x4000000,
        ],
    },
    Case {
        name: "fcmp_of_infinities_and_zeros",
        code: "203c7f800000f2004400203c7f800000f2004480f2000438f201a80002810d000000203cff800000\
                f2004400203cff800000f2004480f2000438f202a80002820d000000203c80000000f20044007000\
                f2004480f2000438f203a80002830d000000f20000b8f204a80002840d000000f200003af205a800\
                02850d000000f23c44383f800000f206a80002860d000000f23c4438bf800000f207a80002870d00\
                0000",
        d: [
            0x0, 0x4000000, 0x4000000, 0x4000000, 0x4000000, 0xc000000, 0x8000000, 0x0,
        ],
    },
    Case {
        name: "fdsub_rounds_to_double",
        code: "7003f2004080203c10000001f2004000f200046c41f900500000f21068004cd0000e",
        d: [0x10000001, 0x401a0000, 0xffffffe0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "fmove_to_integer_rounds_nearest",
        code: "f23c900000000000203c40600000f2004400f2016000203c40200000f2004400f2026000203cc020\
                0000f2004400f2036000203cc0700000f2004400f2046000203c3f000000f2004400f2056000203c\
                be99999af2004400f2066000203c40200000f2004400f2000081f2076480",
        d: [
            0x40200000, 0x4, 0x2, 0xfffffffe, 0xfffffffc, 0x0, 0x0, 0x40000000,
        ],
    },
    Case {
        name: "fmove_to_integer_rounds_zero",
        code: "f23c900000000010203c40600000f2004400f2016000203c40200000f2004400f2026000203cc020\
                0000f2004400f2036000203cc0700000f2004400f2046000203c3f000000f2004400f2056000203c\
                be99999af2004400f2066000203c40200000f2004400f2000081f2076480",
        d: [
            0x40200000, 0x3, 0x2, 0xfffffffe, 0xfffffffd, 0x0, 0x0, 0x40000000,
        ],
    },
    Case {
        name: "fmove_to_integer_rounds_down",
        code: "f23c900000000020203c40600000f2004400f2016000203c40200000f2004400f2026000203cc020\
                0000f2004400f2036000203cc0700000f2004400f2046000203c3f000000f2004400f2056000203c\
                be99999af2004400f2066000203c40200000f2004400f2000081f2076480",
        d: [
            0x40200000, 0x3, 0x2, 0xfffffffd, 0xfffffffc, 0x0, 0xffffffff, 0x40000000,
        ],
    },
    Case {
        name: "fmove_to_integer_rounds_up",
        code: "f23c900000000030203c40600000f2004400f2016000203c40200000f2004400f2026000203cc020\
                0000f2004400f2036000203cc0700000f2004400f2046000203c3f000000f2004400f2056000203c\
                be99999af2004400f2066000203c40200000f2004400f2000081f2076480",
        d: [
            0x40200000, 0x4, 0x3, 0xfffffffe, 0xfffffffd, 0x1, 0x0, 0x40400000,
        ],
    },
    Case {
        name: "fmove_to_memory_integer_sizes",
        code: "41f900500000203c42c60000f2004400f2107800203cc4480000f2004400f228700000022210",
        d: [0xc4480000, 0x6300fce0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0],
    },
    Case {
        name: "fintrz_keeps_large_values",
        code: "203c62800000f2004400f2000083f2016480203cc0600000f2004400f2000083f2026480f203a800\
                02830d000000203c7f800000f2004400f2000083f2046480",
        d: [
            0x7f800000, 0x62800000, 0xc0400000, 0x8000000, 0x7f800000, 0x0, 0x0, 0x0,
        ],
    },
    // IEEE 754 round-to-integral keeps the operand's sign: -0.5 and -0.0 give
    // -0.0, with N and Z set.
    Case {
        name: "fint_and_fintrz_keep_the_sign_of_a_zero",
        code: "203cbf000000f2004480f2000403f201a800f2026400f2000401f203a800f2046400203c80000000\
                f2004403f205a800f2066400f2004401f2076400",
        d: [
            0x80000000, 0xc000000, 0x80000000, 0xc000000, 0x80000000, 0xc000000, 0x80000000,
            0x80000000,
        ],
    },
    Case {
        name: "fmove_x_memory_layout",
        code: "41f90050000070ff2080214000042140000870f9f2004000f21068004cd0000ef2104880f2046080\
                f23c490040020000e000000000000000f2056100f2000522f2066100",
        d: [
            0xfffffff9, 0xc0010000, 0xe0000000, 0x0, 0xfffffff9, 0xe, 0x7, 0x0,
        ],
    },
    Case {
        name: "fmove_x_predecrement_postincrement",
        code: "41f9005000407005f2004000f220680022084cd0001cf21848802a08f2066080",
        d: [
            0x5, 0x500034, 0x40010000, 0xa0000000, 0x0, 0x500040, 0x5, 0x0,
        ],
    },
    Case {
        name: "fmovem_x_round_trip",
        code: "41f9005000407003f200410070f7f2004180f220e00c4cd0000e7000f20041007000f2004180f218\
                d030f2046100f20561802c28fff42e08",
        d: [
            0x0, 0x40000000, 0xc0000000, 0x0, 0x3, 0xfffffff7, 0xc0020000, 0x500040,
        ],
    },
    Case {
        name: "pc_relative_after_an_extension_word",
        code: "f23a5400001af2016000e9fa200c001076020cba40450000000642c460084045000000000000",
        d: [0x0, 0x2a, 0x404, 0x2, 0x4, 0x0, 0x0, 0x0],
    },
    Case {
        name: "abcd_sbcd_nbcd",
        code: "7045723844fc0004c30042c2028200000015263c00000099780144fc0004c70442c5028500000015\
                7c107e0144fc00008d0742c0028000000015",
        d: [0x0, 0x83, 0x0, 0x0, 0x1, 0x15, 0x9, 0x1],
    },
    Case {
        name: "sbcd_nbcd_borrow",
        code: "7005721044fc0010810142c2028200000015762544fc0004480342c40284000000157a0044fc0004\
                480542c60286000000157e0044fc00104807",
        d: [0x94, 0x10, 0x11, 0x75, 0x11, 0x0, 0x4, 0x99],
    },
    // By the manual: the quotient of 0x80000000 / -1 does not fit, so V is set
    // and the operands stay. qemu-user 8.2.2 dies with a host SIGFPE here.
    Case {
        name: "divide_the_most_negative_by_minus_one",
        code: "203c8000000072ff74094c41080242c3028300000013283c8000000089fcffff42c5028500000013",
        d: [0x80000000, 0xffffffff, 9, 2, 0x80000000, 2, 0, 0],
    },
];
