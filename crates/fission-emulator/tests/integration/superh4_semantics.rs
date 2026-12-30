//! SuperH-4 Linux user mode: process start state, the `trapa` system call ABI
//! and instructions whose lifting or evaluation differed from the SH-4
//! Software Manual (REJ09B0318).
//!
//! The programs are `sh4-linux-gnu-as --little` output, one halfword each.

use fission_emulator::observe::ShadowMode;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::{
    Emulator, LinuxEnv, MachineState, RunOutcome, TaintSource, UnansweredUseropPolicy,
};

const CODE: u64 = 0x0040_1000;
const DATA: u64 = 0x0041_0000;
const SENTINEL: u64 = 0x0F15_5000;
const ONE: u64 = 0x3ff0_0000_0000_0000;

/// An SH-4 process about to run `code`, which ends in `rts`.
fn machine(code: &[u16]) -> Emulator {
    let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut state = MachineState::new();
    state.page_map.set_64bit(false);
    state
        .page_map
        .map_region(CODE, 0x1000, prot::READ | prot::EXEC, true);
    state.write_ram_unprotected(CODE, &bytes).unwrap();
    state
        .page_map
        .map_region(DATA, 0x1000, prot::READ | prot::WRITE, true);
    let mut emu = Emulator::from_image(
        state,
        "SuperH4:LE:32:default",
        "ELF",
        Box::new(LinuxEnv::new()),
    )
    .expect("SuperH4 emulator");
    emu.set_unanswered_userop_policy(UnansweredUseropPolicy::Fail);
    emu.write_register_u64("PR", SENTINEL).unwrap();
    emu.pc = CODE;
    emu.max_inst = Some(100);
    emu
}

fn set(emu: &mut Emulator, registers: &[(&str, u64)]) {
    for &(name, value) in registers {
        emu.write_register_u64(name, value).unwrap();
    }
}

#[track_caller]
fn expect(emu: &mut Emulator, registers: &[(&str, u64)]) {
    for &(name, value) in registers {
        let got = emu.read_register_u64(name).unwrap();
        assert_eq!(got, value, "{name}: got {got:#x}, want {value:#x}");
    }
}

fn run(emu: &mut Emulator) {
    assert_eq!(emu.run_until_pc(SENTINEL).unwrap(), RunOutcome::Returned);
}

fn store(emu: &mut Emulator, at: u64, bytes: &[u8]) {
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, at, bytes).unwrap();
}

fn load(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, at, len).unwrap()
}

/// Linux starts with FPSCR.PR=1; `FTRC` saturates and turns a NaN into the
/// minimum; every NaN result is SH-4's qNaN.
#[test]
fn double_precision_at_start_ftrc_and_default_nan() {
    let mut emu = machine(&[
        0xf03d, 0x005a, // ftrc dr0,fpul ; sts fpul,r0
        0xf23d, 0x015a, // ftrc dr2,fpul ; sts fpul,r1
        0xf43d, 0x025a, // ftrc dr4,fpul ; sts fpul,r2
        0xf600, // fadd dr0,dr6
        0xfa83, // fdiv dr8,dr10
        0xf0bd, 0x035a, // fcnvds dr0,fpul ; sts fpul,r3
        0x000b, 0x0009, // rts ; nop
    ]);
    expect(&mut emu, &[("FPSCR", 0x0008_0000), ("FPSCR_PR", 1)]);
    set(
        &mut emu,
        &[
            ("dr0", 0x7ff4_0000_0000_0001),
            ("dr2", f64::INFINITY.to_bits()),
            ("dr4", (-1e300f64).to_bits()),
            ("dr6", ONE),
            ("dr8", 0),
            ("dr10", 0),
        ],
    );
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("r0", 0x8000_0000),
            ("r1", 0x7fff_ffff),
            ("r2", 0x8000_0000),
            ("r3", 0x7fbf_ffff),
            ("dr6", 0x7ff7_ffff_ffff_ffff),
            ("dr10", 0x7ff7_ffff_ffff_ffff),
        ],
    );
}

/// `fmac` rounds once: (1+2^-23)(1-2^-23) - 1 is -2^-46, not zero.
#[test]
fn fmac_is_fused() {
    let mut emu = machine(&[0xf7fd, 0xf21e, 0x000b, 0x0009]);
    set(
        &mut emu,
        &[
            ("fr0", 0x3f80_0001),
            ("fr1", 0x3f7f_fffe),
            ("fr2", 0xbf80_0000),
        ],
    );
    run(&mut emu);
    expect(&mut emu, &[("fr2", 0xa880_0000)]);
}

/// `fschg` changes the width `fmov` moves and `fpchg` the arithmetic
/// precision. `fschg` is defined only with PR=0, so `fpchg` comes first.
#[test]
fn fschg_and_fpchg_change_what_the_next_instruction_does() {
    let mut emu = machine(&[
        0xf7fd, // fpchg
        0xf3fd, 0xf20c, 0xf3fd, // fschg ; fmov dr0,dr2 ; fschg
        0xf540, 0xf7fd, // fadd fr4,fr5 ; fpchg
        0xfa80, // fadd dr8,dr10
        0x000b, 0x0009,
    ]);
    set(
        &mut emu,
        &[
            ("dr0", 0x1111_1111_2222_2222),
            ("fr4", u64::from(1.5f32.to_bits())),
            ("fr5", u64::from(2.0f32.to_bits())),
            ("dr8", ONE),
            ("dr10", 2.0f64.to_bits()),
        ],
    );
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("dr2", 0x1111_1111_2222_2222),
            ("fr5", u64::from(3.5f32.to_bits())),
            ("dr10", 3.0f64.to_bits()),
            ("FPSCR", 0x0008_0000),
        ],
    );
}

/// `frchg` exchanges FR0-FR15 with XF0-XF15.
#[test]
fn frchg_swaps_the_register_banks() {
    // fpchg ; frchg ; fmov fr1,fr2 ; frchg
    let mut emu = machine(&[0xf7fd, 0xfbfd, 0xf21c, 0xfbfd, 0x000b, 0x0009]);
    for i in 0..16 {
        set(
            &mut emu,
            &[(&format!("fr{i}"), 100 + i), (&format!("xf{i}"), 200 + i)],
        );
    }
    run(&mut emu);
    expect(
        &mut emu,
        &[("fr1", 101), ("fr2", 102), ("xf1", 201), ("xf2", 201)],
    );
}

/// `lds` and `lds.l` to FPSCR exchange the banks when they change FR, so
/// restoring a saved FPSCR undoes `frchg`; loading the same FR does not.
#[test]
fn loading_fpscr_swaps_the_banks_when_fr_changes() {
    let mut emu = machine(&[
        0xf7fd, 0x086a, // fpchg ; sts fpscr,r8
        0xfbfd, 0x486a, 0xf21c, // frchg ; lds r8,fpscr ; fmov fr1,fr2
        0x4466, 0xf31c, // lds.l @r4+,fpscr ; fmov fr1,fr3
        0x486a, 0xf41c, // lds r8,fpscr ; fmov fr1,fr4
        0x486a, 0xf51c, // lds r8,fpscr ; fmov fr1,fr5
        0x000b, 0x0009,
    ]);
    store(&mut emu, DATA, &0x0020_0000u32.to_le_bytes());
    set(&mut emu, &[("r4", DATA), ("fr1", 101), ("xf1", 201)]);
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("fr2", 101),
            // Written while bank 1 was FR, so it is XF after the restore.
            ("xf3", 201),
            ("fr4", 101),
            ("fr5", 101),
            ("xf1", 201),
            ("r4", DATA + 4),
            ("FPSCR", 0),
        ],
    );
}

/// The bytes of the banks move with their taint, and only if FR changes.
#[test]
fn exchanging_the_banks_moves_the_taint() {
    // lds r0,fpscr
    for (loaded, moved) in [(0x0028_0000u64, true), (0x0008_0000, false)] {
        let mut emu = machine(&[0x406a, 0x000b, 0x0009]);
        emu.set_shadow_mode(ShadowMode::Taint);
        set(&mut emu, &[("r0", loaded), ("fr3", 103), ("xf3", 203)]);
        for name in ["fr3", "xf3"] {
            let source = emu.taint.add_source(TaintSource {
                label: name.into(),
                pc: 0,
                addr: 0,
                len: 4,
            });
            let mut registers = emu.register_map.iter();
            let found = registers.find(|(register, _)| register.eq_ignore_ascii_case(name));
            let &(space, offset, _) = found.expect(name).1;
            for at in 0..4 {
                emu.state.set_shadow_memory(space, offset + at, source);
            }
        }
        run(&mut emu);
        let (front, back) = if moved {
            ("xf3", "fr3")
        } else {
            ("fr3", "xf3")
        };
        for (register, from) in [("fr3", front), ("xf3", back)] {
            let set = emu.register_taint(register).expect(register);
            assert_eq!(
                emu.taint.labels(set),
                [from],
                "{register} after {loaded:#x}"
            );
        }
        assert_eq!(emu.register_taint("fr2"), None);
    }
}

/// Little-endian element order of `fipr`, `ftrv` and the XD pairs.
#[test]
fn vector_and_extended_double_element_order() {
    let mut emu = machine(&[
        0xf7fd, // fpchg
        0xf4ed, // fipr fv0,fv4
        0xf9fd, // ftrv xmtrx,fv8
        0xf3fd, 0xf30c, 0xf3fd, // fschg ; fmov dr0,xd2 ; fschg
        0x000b, 0x0009,
    ]);
    let single = |x: f32| u64::from(x.to_bits());
    for i in 0..4 {
        let x = i as f32 + 1.0;
        set(
            &mut emu,
            &[
                (&format!("fr{i}"), single(x)),
                (&format!("fr{}", i + 4), single(x + 4.0)),
                (&format!("fr{}", i + 8), single(x)),
            ],
        );
    }
    for i in 0..16 {
        let diagonal = [(0, 1.0), (5, 10.0), (10, 100.0), (15, 1000.0)];
        let value = diagonal.iter().find(|d| d.0 == i).map_or(0.0, |d| d.1);
        set(&mut emu, &[(&format!("xf{i}"), single(value))]);
    }
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("fr4", single(5.0)),
            ("fr6", single(7.0)),
            ("fr7", single(70.0)),
            ("fr8", single(1.0)),
            ("fr9", single(20.0)),
            ("fr10", single(300.0)),
            ("fr11", single(4000.0)),
            ("xf2", single(1.0)),
            ("xf3", single(2.0)),
        ],
    );
}

#[test]
fn multiply_and_accumulate() {
    let mut emu = machine(&[
        0x0028, 0x0048, // clrmac ; clrs
        0x454f, 0x001a, 0x010a, // mac.w @r4+,@r5+ ; sts macl,r0 ; sts mach,r1
        0x0028, // clrmac
        0x066f, 0x021a, 0x030a, // mac.l @r6+,@r6+ ; sts macl,r2 ; sts mach,r3
        0x0058, // sets
        0x481a, 0x490a, // lds r8,macl ; lds r9,mach
        0x4baf, 0x0c1a, 0x0d0a, // mac.w @r10+,@r11+ ; sts macl,r12 ; sts mach,r13
        0x4e1a, 0x410a, // lds r14,macl ; lds r1,mach
        0x0f7f, 0x081a, 0x090a, // mac.l @r7+,@r15+ ; sts macl,r8 ; sts mach,r9
        0x0048, // clrs
        0x000b, 0x0009,
    ]);
    store(&mut emu, DATA, &3i16.to_le_bytes());
    store(&mut emu, DATA + 0x10, &5i16.to_le_bytes());
    store(&mut emu, DATA + 0x20, &7i32.to_le_bytes());
    store(&mut emu, DATA + 0x24, &11i32.to_le_bytes());
    store(&mut emu, DATA + 0x30, &0x100i16.to_le_bytes());
    store(&mut emu, DATA + 0x40, &2i32.to_le_bytes());
    store(&mut emu, DATA + 0x50, &3i32.to_le_bytes());
    set(
        &mut emu,
        &[
            ("r4", DATA),
            ("r5", DATA + 0x10),
            ("r6", DATA + 0x20),
            ("r7", DATA + 0x40),
            ("r8", 0x7fff_ff00),
            ("r9", 0),
            ("r10", DATA + 0x30),
            ("r11", DATA + 0x30),
            ("r14", 0xffff_ffff),
            ("r15", DATA + 0x50),
        ],
    );
    // `sts mach,r1` writes the register `lds r1,mach` reads later: stop before
    // `lds r14,macl` to give the second saturating case its own high half.
    let stop = CODE + 2 * 15;
    emu.set_breakpoint(stop);
    assert_eq!(
        emu.run_until_pc(SENTINEL).unwrap(),
        RunOutcome::HitBreakpoint(stop)
    );
    expect(
        &mut emu,
        &[
            ("r0", 15),
            ("r1", 0),
            ("r2", 77),
            ("r3", 0),
            ("r6", DATA + 0x28),
            // S=1: MAC.W saturates MACL and sets MACH's LSB.
            ("r12", 0x7fff_ffff),
            ("r13", 1),
        ],
    );
    set(&mut emu, &[("r1", 0x7fff)]);
    assert!(emu.clear_breakpoint(stop));
    run(&mut emu);
    // S=1: MAC.L saturates at 48 bits.
    expect(&mut emu, &[("r8", 0xffff_ffff), ("r9", 0x7fff)]);
}

#[test]
fn post_increment_and_pre_decrement_with_two_registers() {
    let mut emu = machine(&[
        0x6214, 0x6435, 0x6656, // mov.{b,w,l} @rM+,rN
        0x2724, 0x2845, 0x2966, // mov.{b,w,l} rM,@-rN
        0x000b, 0x0009,
    ]);
    store(&mut emu, DATA, &0x8765_4381u32.to_le_bytes());
    for (load, save) in [("r1", "r7"), ("r3", "r8"), ("r5", "r9")] {
        set(&mut emu, &[(load, DATA), (save, DATA + 0x20)]);
    }
    set(&mut emu, &[("r8", DATA + 0x30), ("r9", DATA + 0x40)]);
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("r1", DATA + 1),
            ("r2", 0xffff_ff81),
            ("r3", DATA + 2),
            ("r4", 0x4381),
            ("r5", DATA + 4),
            ("r6", 0x8765_4381),
            ("r7", DATA + 0x1f),
            ("r8", DATA + 0x2e),
            ("r9", DATA + 0x3c),
        ],
    );
    assert_eq!(load(&mut emu, DATA + 0x1f, 1), [0x81]);
    assert_eq!(load(&mut emu, DATA + 0x2e, 2), [0x81, 0x43]);
    let saved = load(&mut emu, DATA + 0x3c, 4);
    assert_eq!(saved, 0x8765_4381u32.to_le_bytes());
}

#[test]
fn post_increment_and_pre_decrement_with_one_register() {
    let mut emu = machine(&[
        0x6114, 0x6225, 0x6336, // mov.{b,w,l} @rN+,rN
        0x2444, 0x2555, 0x2666, // mov.{b,w,l} rN,@-rN
        0x000b, 0x0009,
    ]);
    store(&mut emu, DATA, &0x8765_4381u32.to_le_bytes());
    set(
        &mut emu,
        &[
            ("r1", DATA),
            ("r2", DATA),
            ("r3", DATA),
            ("r4", DATA + 0x20),
            ("r5", DATA + 0x30),
            ("r6", DATA + 0x40),
        ],
    );
    run(&mut emu);
    expect(
        &mut emu,
        &[
            ("r1", 0xffff_ff81),
            ("r2", 0x4381),
            ("r3", 0x8765_4381),
            ("r4", DATA + 0x1f),
            ("r5", DATA + 0x2e),
            ("r6", DATA + 0x3c),
        ],
    );
    assert_eq!(load(&mut emu, DATA + 0x1f, 1), [0x20]);
    assert_eq!(load(&mut emu, DATA + 0x2e, 2), [0x30, 0x00]);
    assert_eq!(
        load(&mut emu, DATA + 0x3c, 4),
        (DATA as u32 + 0x40).to_le_bytes()
    );
}

#[test]
fn ldc_sr_updates_the_flags_and_cache_operations_run() {
    let mut emu = machine(&[
        0x410e, 0x0229, // ldc r1,sr ; movt r2
        0x0493, 0x04a3, 0x04b3, 0x04e3, 0x00ab, // ocbi ocbp ocbwb icbi synco
        0x000b, 0x0009,
    ]);
    set(&mut emu, &[("r1", 0x101), ("r4", DATA)]);
    run(&mut emu);
    expect(&mut emu, &[("r2", 1), ("Q", 1), ("T", 1)]);
}

#[test]
fn trapa_makes_linux_system_calls() {
    let mut emu = machine(&[
        0xe314, 0xc310, 0x6803, // getpid
        0xe304, 0xe401, 0xe603, 0xc313, 0x6903, // write(1, r5, 3)
        0xe35a, 0xc316, 0x6a03, // old_mmap, which the table refuses
        0xe301, 0xe407, 0xc311, // exit(7)
        0x000b, 0x0009,
    ]);
    store(&mut emu, DATA, b"sh\n");
    set(&mut emu, &[("r5", DATA)]);
    let pid = u64::from(emu.current_tid);
    assert_eq!(
        emu.run_until_pc(SENTINEL).unwrap(),
        RunOutcome::ProcessExited
    );
    assert_eq!(emu.exit_code, Some(7));
    // A failed call returns the negative errno: -ENOSYS.
    expect(&mut emu, &[("r8", pid), ("r9", 3), ("r10", 0xffff_ffda)]);
}

/// `clone(flags, newsp, ptid, ctid, tls)` with the 8-byte aligned stack and
/// flags glibc passes: the child starts with GBR = `tls`, and its exit clears
/// `ctid` and wakes the parent.
#[test]
fn clone_starts_a_thread_with_its_own_gbr() {
    const TLS: u64 = 0x0041_0c00;
    let mut emu = machine(&[
        0xe378, 0xc315, // clone
        0x2008, 0x8b03, // tst r0,r0 ; bf parent
        0x0112, 0x2912, // stc gbr,r1 ; mov.l r1,@r9
        0xe301, 0xc311, // exit
        0x6803, 0x6463, 0xe500, 0x6683, 0xe700, // parent: r8 = tid
        0x333c, 0xc314, // futex(ptid, FUTEX_WAIT, tid, NULL)
        0x000b, 0x0009,
    ]);
    set(
        &mut emu,
        &[
            ("r4", 0x003d_0f00),
            ("r5", DATA + 0x808),
            ("r6", DATA),
            ("r7", DATA),
            ("r0", TLS),
            ("r9", DATA + 8),
        ],
    );
    let parent = u64::from(emu.current_tid);
    run(&mut emu);
    let tid = emu.read_register_u64("r8").unwrap();
    assert!(tid != parent && (tid as i32) > 0, "clone returned {tid:#x}");
    assert_eq!(load(&mut emu, DATA + 8, 4), (TLS as u32).to_le_bytes());
    assert_eq!(load(&mut emu, DATA, 4), [0; 4]);
}

/// `trapa #0x3e` is Linux's BUG trap, not a system call.
#[test]
fn a_debug_trap_is_not_a_system_call() {
    let mut emu = machine(&[0xc33e, 0x000b, 0x0009]);
    emu.run_until_pc(SENTINEL)
        .expect_err("an unanswered TrapAlways");
}
