//! An instruction that faults leaves nothing behind, and completes when it is
//! run again.

use super::*;

/// Instructions that change a register, the flags or memory on the way to an
/// access that can fault. `RBX` and `RSI` point just below the second page of
/// `DATA`, `RDI` just below the third.
const RESTARTED: [(&str, &[u8]); 26] = [
    ("add [rbx], rax", &[0x48, 0x01, 0x03]),
    ("stc; sbb [rbx], rax", &[0xF9, 0x48, 0x19, 0x03]),
    ("shl qword ptr [rbx], 3", &[0x48, 0xC1, 0x23, 0x03]),
    ("bts qword ptr [rbx], 63", &[0x48, 0x0F, 0xBA, 0x2B, 0x3F]),
    ("xadd [rbx], rax", &[0x48, 0x0F, 0xC1, 0x03]),
    ("xchg [rbx], rax", &[0x48, 0x87, 0x03]),
    ("cmpxchg [rbx], rdx", &[0x48, 0x0F, 0xB1, 0x13]),
    ("mul qword ptr [rbx]", &[0x48, 0xF7, 0x23]),
    ("movups [rbx], xmm0", &[0x0F, 0x11, 0x03]),
    ("movups xmm1, [rbx]", &[0x0F, 0x10, 0x0B]),
    ("fld1; fstp qword ptr [rbx]", &[0xD9, 0xE8, 0xDD, 0x1B]),
    ("lodsb", &[0xAC]),
    ("lodsq", &[0x48, 0xAD]),
    ("movsq", &[0x48, 0xA5]),
    ("rep movsb", &[0xF3, 0xA4]),
    ("rep stosq", &[0xF3, 0x48, 0xAB]),
    ("repe cmpsb", &[0xF3, 0xA6]),
    ("repne scasb", &[0xF2, 0xAE]),
    ("push qword ptr [rbx]", &[0xFF, 0x33]),
    ("pop qword ptr [rbx]", &[0x8F, 0x03]),
    (
        "mov rsp, rbx; add rsp, 8; push rax",
        &[0x48, 0x89, 0xDC, 0x48, 0x83, 0xC4, 0x08, 0x50],
    ),
    ("mov rsp, rbx; pop rax", &[0x48, 0x89, 0xDC, 0x58]),
    (
        "mov rsp, rbx; add rsp, 8; .byte 0xE8, 0, 0, 0, 0",
        &[
            0x48, 0x89, 0xDC, 0x48, 0x83, 0xC4, 0x08, 0xE8, 0x00, 0x00, 0x00, 0x00,
        ],
    ),
    ("mov rbp, rbx; leave", &[0x48, 0x89, 0xDD, 0xC9]),
    // Two pushes, on either side of the page boundary.
    (
        "mov rsp, rbx; add rsp, 12; enter 16, 1",
        &[
            0x48, 0x89, 0xDC, 0x48, 0x83, 0xC4, 0x0C, 0xC8, 0x10, 0x00, 0x01,
        ],
    ),
    ("sgdt [rbx]", &[0x0F, 0x01, 0x03]),
];

fn restarted_guest(code: &[u8]) -> Guest {
    let mut code = code.to_vec();
    code.push(0xF4);
    let mut guest = Guest::new(&code);
    guest.handler(PF, DEMAND_PAGING);
    // On a stack of its own: some of these have theirs in `DATA`.
    guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
    let pattern: Vec<u8> = (0..0x3000u32).map(|i| (i * 7 + 3) as u8).collect();
    guest
        .machine()
        .bus
        .load_phys_bytes(DATA_FRAMES, &pattern)
        .unwrap();
    for (register, value) in [
        ("RAX", 0x1122_3344_5566_7788),
        ("RCX", 9),
        ("RDX", 0x0102_0304_0506_0708),
        ("RBX", DATA + 0xFFC),
        ("RBP", 0),
        ("RSI", DATA + 0xFFD),
        ("RDI", DATA + 0x1FFC),
        ("XMM0_Qa", 0x0F0E_0D0C_0B0A_0908),
        ("XMM0_Qb", 0x1716_1514_1312_1110),
    ] {
        guest.set(register, value);
    }
    guest
}

/// Everything the instruction can have changed.
fn outcome(guest: &mut Guest) -> (Vec<u64>, Vec<u8>) {
    let mut registers = guest.gprs().to_vec();
    for name in [
        "CF", "PF", "AF", "ZF", "SF", "OF", "DF", "XMM1_Qa", "XMM1_Qb",
    ] {
        registers.push(guest.get(name));
    }
    registers.push(guest.emu.pc);
    let mut memory = vec![0; 0x3000];
    guest
        .machine()
        .bus
        .read_phys_bytes(DATA_FRAMES, &mut memory)
        .unwrap();
    (registers, memory)
}

#[test]
fn an_instruction_completes_after_its_page_faults_are_handled() {
    for (name, code) in RESTARTED {
        let mut mapped = restarted_guest(code);
        for page in 0..3 {
            mapped.map_data(page, PRESENT | WRITABLE | USER_PAGE);
        }
        assert_eq!(mapped.run().interrupts_delivered, 0, "{name}");

        let mut faulting = restarted_guest(code);
        assert!(faulting.run().interrupts_delivered > 0, "{name}");
        assert_eq!(outcome(&mut faulting), outcome(&mut mapped), "{name}");
    }
}

#[test]
fn a_page_fault_finds_the_registers_and_memory_of_before_the_instruction() {
    for (name, code) in RESTARTED {
        // Neither, only the first or only the second of the first two pages.
        for present in 0..3u64 {
            let mut guest = restarted_guest(code);
            guest.handler(PF, &[0xF4] /* hlt */);
            guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
            if let Some(page) = present.checked_sub(1) {
                guest.map_data(page, PRESENT | WRITABLE);
            }
            // Step to the fault; the pages may be enough for the instruction.
            let in_handler =
                |guest: &Guest| (HANDLERS..HANDLERS + 256 * HANDLER_SIZE).contains(&guest.emu.pc);
            let mut before = outcome(&mut guest);
            while !in_handler(&guest) && !guest.machine().cpu.halted {
                before = outcome(&mut guest);
                guest.try_run(1).unwrap();
            }
            if !in_handler(&guest) {
                continue;
            }
            let frame = guest.frame(true);
            let mut after = outcome(&mut guest);
            // The handler's own registers, from what the processor pushed.
            after.0[4] = frame.rsp;
            *after.0.last_mut().unwrap() = frame.rip;
            assert_eq!(after, before, "{name} with page {present}");
        }
    }
}

#[test]
fn string_output_reaches_a_device_once_across_a_page_fault() {
    let mut guest = Guest::new(&[
        0xBA, 0xF8, 0x03, 0x00, 0x00, 0xB9, 0x06, 0x00, 0x00, 0x00, 0xF3, 0x6E, 0xF4,
    ] /* mov edx, 0x3F8; mov ecx, 6; rep outsb; hlt */);
    guest.handler(PF, DEMAND_PAGING);
    guest
        .machine()
        .bus
        .load_phys_bytes(DATA_FRAMES + 0xFFD, b"abcdef")
        .unwrap();
    guest.set("RSI", DATA + 0xFFD);
    let stats = guest.run();
    assert_eq!(stats.serial_output, b"abcdef");
    assert_eq!((guest.get("RCX"), guest.get("RSI")), (0, DATA + 0x1003));
}

#[test]
fn string_input_does_not_read_the_device_before_its_memory_is_there() {
    let mut guest = Guest::new(&[
        0xBA, 0xF8, 0x03, 0x00, 0x00, 0xB9, 0x02, 0x00, 0x00, 0x00, 0xF3, 0x6C, 0xF4,
    ] /* mov edx, 0x3F8; mov ecx, 2; rep insb; hlt */);
    guest.handler(PF, DEMAND_PAGING);
    {
        let mut m = guest.machine();
        let com1 = m.com1;
        let uart = m
            .bus
            .device_mut::<fission_emulator::system::devices::Uart16550>(com1)
            .unwrap();
        uart.push_input(b"xy");
    }
    guest.set("RDI", DATA + 0xFFF);
    guest.run();
    let mut stored = [0; 2];
    guest
        .machine()
        .bus
        .read_phys_bytes(DATA_FRAMES + 0xFFF, &mut stored)
        .unwrap();
    assert_eq!(&stored, b"xy");
}

/// The index of the bit, or a register and flags as they are on real
/// processors when there is none. The p-code wrote the operand's width less one
/// or zero, and `get_order` of Linux returned 32 for a page.
#[test]
fn a_bit_scan_finds_a_bit_or_leaves_the_register_alone() {
    const BEFORE: u64 = 0x1122_3344_5566_7788;
    const AT: u64 = 0x13_0000;
    let guest = &mut Guest::new(&[]);
    for (width, prefixes) in [(2, &[0x66][..]), (4, &[]), (8, &[0x48])] {
        // An `F3` prefix makes TZCNT and LZCNT of them, but only where CPUID
        // reports those.
        for repeat in [&[][..], &[0xF3]] {
            for (opcode, operand) in [(0xBC, 0xC1), (0xBC, 0x03), (0xBD, 0xC1), (0xBD, 0x03)] {
                for value in [0, 1, 0x50, 0x8000, 0x1_0000, 0x8000_0000, 1 << 40, u64::MAX] {
                    let code = [repeat, prefixes, &[0x0F, opcode, operand, 0xF4]].concat();
                    {
                        let mut m = guest.machine();
                        m.bus.load_phys_bytes(KERNEL, &code).unwrap();
                        m.bus.write_phys_u64(AT, value);
                        m.cpu.halted = false;
                    }
                    guest.emu.pc = KERNEL;
                    for (register, value) in [
                        ("RAX", BEFORE),
                        ("RCX", value),
                        ("RBX", AT),
                        ("RSP", KERNEL_STACK),
                    ] {
                        guest.set(register, value);
                    }
                    guest.run();
                    let bits = value << (64 - 8 * width) >> (64 - 8 * width);
                    let index = if opcode == 0xBC {
                        bits.trailing_zeros()
                    } else {
                        63 - bits.leading_zeros().min(63)
                    };
                    let expected = match (bits, width) {
                        (0, _) => BEFORE,
                        (_, 2) => BEFORE & !0xFFFF | u64::from(index),
                        _ => index.into(),
                    };
                    assert_eq!(
                        (guest.get("RAX"), guest.get("ZF")),
                        (expected, u64::from(bits == 0)),
                        "{code:02X?} of {value:#x}"
                    );
                }
            }
        }
    }
    let mut guest =
        Guest::boot_sector(&[0x66, 0x0F, 0xBD, 0xC1, 0xF4] /* bsr eax, ecx; hlt */);
    guest.set("EAX", 77);
    guest.set("ECX", 0);
    guest.run();
    assert_eq!((guest.get("EAX"), guest.get("ZF")), (77, 1));
}

fn divide(guest: &mut Guest, code: &[u8], rax: u64, rdx: u64, rcx: u64) -> Option<(u64, u64)> {
    guest
        .machine()
        .bus
        .load_phys_bytes(KERNEL, &[code, &[0xF4]].concat())
        .unwrap();
    guest.machine().cpu.halted = false;
    guest.emu.pc = KERNEL;
    for (register, value) in [
        ("RAX", rax),
        ("RDX", rdx),
        ("RCX", rcx),
        ("RSP", KERNEL_STACK),
    ] {
        guest.set(register, value);
    }
    guest.run();
    if guest.halted_in() == Some(DE) {
        assert_eq!(guest.frame(false).rip, KERNEL);
        assert_eq!((guest.get("RAX"), guest.get("RDX")), (rax, rdx));
        return None;
    }
    assert_eq!(guest.emu.pc, KERNEL + code.len() as u64 + 1);
    Some((guest.get("RAX"), guest.get("RDX")))
}

#[test]
fn div_and_idiv_give_the_quotient_and_remainder_or_a_divide_error() {
    let guest = &mut Guest::new(&[]);
    let mut divide = |code: &[u8], rax, rdx, rcx| divide(guest, code, rax, rdx, rcx);
    let values = [
        0,
        1,
        7,
        100,
        u64::MAX,
        u64::MAX - 6,
        1 << 63,
        0x1234_5678_9ABC_DEF0,
    ];
    for a in values {
        for b in values {
            let unsigned = a.checked_div(b).map(|q| (q, a % b));
            assert_eq!(
                divide(&[0x48, 0xF7, 0xF1] /* div rcx */, a, 0, b),
                unsigned,
                "{a:#x} / {b:#x}"
            );
            let (sa, sb) = (a as i64, b as i64);
            let signed = sa.checked_div(sb).map(|q| (q as u64, (sa % sb) as u64));
            let high = (sa >> 63) as u64;
            assert_eq!(
                divide(&[0x48, 0xF7, 0xF9] /* idiv rcx */, a, high, b),
                signed,
                "{sa} / {sb}"
            );

            let (a32, b32) = (a as u32, b as u32);
            let unsigned = a32
                .checked_div(b32)
                .map(|q| (u64::from(q), u64::from(a32 % b32)));
            assert_eq!(
                divide(&[0xF7, 0xF1] /* div ecx */, a, 0, b),
                unsigned,
                "{a32:#x} / {b32:#x}"
            );
        }
    }
    // The dividend is twice as wide as the operand.
    assert_eq!(
        divide(&[0x48, 0xF7, 0xF1] /* div rcx */, 0, 1, 2),
        Some((1 << 63, 0))
    );
    assert_eq!(divide(&[0x48, 0xF7, 0xF1] /* div rcx */, 0, 2, 2), None);
    assert_eq!(
        divide(&[0xF7, 0xF9] /* idiv ecx */, 0, 0xFFFF_FFFF, 4),
        Some((0xC000_0000, 0))
    );
    // 8-bit operands use AX, and AH is a register; 16-bit ones keep the rest.
    assert_eq!(
        divide(&[0xF6, 0xF1] /* div cl */, 0xAA_0107, 9, 0x10),
        Some((0xAA_0710, 9))
    );
    assert_eq!(divide(&[0xF6, 0xF1] /* div cl */, 0x1000, 9, 0x10), None);
    assert_eq!(
        divide(&[0xF6, 0xF9] /* idiv cl */, 0xFFF9, 9, 2),
        Some((0xFFFD, 9))
    );
    assert_eq!(
        divide(&[0xF6, 0xF5] /* div ch */, 21, 9, 0x0400),
        Some((0x0105, 9))
    );
    assert_eq!(
        divide(
            &[0x66, 0xF7, 0xF9], /* idiv cx */
            0xAB_FFF9,
            0xCD_FFFF,
            2
        ),
        Some((0xAB_FFFD, 0xCD_FFFF))
    );
}

/// The read of a read-modify-write instruction is checked as a write, so that
/// its page fault says so, even if the instruction would write nothing new.
#[test]
fn a_read_modify_write_faults_as_a_write() {
    const WP: u64 = 1 << 16;
    for code in [
        &[0x01, 0x01][..],                     // add [rcx], eax
        &[0x01, 0x05, 0xFA, 0xFF, 0x0F, 0x00], // add [rip + 0xFFFFA], eax
        &[0x01, 0x04, 0x25, 0, 0, 0x20, 0],    // add [0x200000], eax
        &[0x87, 0x01],                         // xchg [rcx], eax
        &[0xF0, 0xFF, 0x01],                   // lock inc dword ptr [rcx]
        &[0xC0, 0x21, 0x03],                   // shl byte ptr [rcx], 3
        &[0x0F, 0xBA, 0x29, 0x00],             // bts dword ptr [rcx], 0
        &[0x0F, 0xC1, 0x11],                   // xadd [rcx], edx
        &[0x0F, 0xB1, 0x11],                   // cmpxchg [rcx], edx
        &[0x48, 0x0F, 0xC7, 0x09],             // cmpxchg16b [rcx]
    ] {
        for (flags, error_code) in [(0, 2), (PRESENT, 3)] {
            let mut guest = Guest::new(code);
            guest.map_data(0, flags);
            guest.machine().cpu.cr0 |= WP;
            guest.set("RCX", DATA);
            // Not what memory holds, so that both comparisons fail.
            guest.set("RAX", 1);
            let frame = guest.takes(PF);
            assert_eq!(
                (frame.error_code, frame.rip),
                (Some(error_code), KERNEL),
                "{code:02X?}"
            );
            assert_eq!(guest.get("CR2"), DATA, "{code:02X?}");
        }
    }

    // Reads alone, and reads and writes at two addresses.
    for code in [
        &[0x3B, 0x01, 0xF4][..],         // cmp eax, [rcx]; hlt
        &[0x39, 0x01, 0xF4],             // cmp [rcx], eax; hlt
        &[0x0F, 0xBA, 0x21, 0x00, 0xF4], // bt dword ptr [rcx], 0; hlt
        &[0xFF, 0x34, 0x24, 0xF4],       // push qword ptr [rsp]; hlt
        &[0xA5, 0xF4],                   // movsd; hlt
    ] {
        let mut guest = Guest::new(code);
        guest.map_data(0, PRESENT | WRITABLE);
        guest.map_data(1, PRESENT);
        guest.machine().cpu.cr0 |= WP;
        for (register, value) in [
            ("RCX", DATA + 0x1000),
            ("RSP", DATA + 0x1000),
            ("RSI", DATA + 0x1000),
            ("RDI", DATA),
        ] {
            guest.set(register, value);
        }
        assert_eq!(guest.run().interrupts_delivered, 0, "{code:02X?}");
    }
}

/// `0F 18` to `0F 1F` have an operand that a processor without MPX and CET never
/// looks at. Nothing is mapped at `RCX`.
#[test]
fn hints_do_not_access_their_operand() {
    for hint in [
        &[0x0F, 0x18, 0x01][..], // prefetchnta [rcx]
        &[0x0F, 0x19, 0x01],
        &[0x0F, 0x1A, 0x01],                   // bndldx bnd0, [rcx]
        &[0x66, 0x0F, 0x1A, 0x01],             // bndmov bnd0, [rcx]
        &[0xF3, 0x0F, 0x1A, 0x01],             // bndcl bnd0, [rcx]
        &[0x0F, 0x1B, 0x01],                   // bndstx [rcx], bnd0
        &[0xF3, 0x0F, 0x1B, 0x44, 0x81, 0x08], // bndmk bnd0, [rcx + rax*4 + 8]
        &[0x0F, 0x1C, 0x01],                   // cldemote [rcx]
        &[0x0F, 0x1D, 0x01],
        &[0x0F, 0x1E, 0x01],
        &[0xF3, 0x48, 0x0F, 0x1E, 0xC8], // rdsspq rax
        &[0xF3, 0x0F, 0x1E, 0xFA],       // endbr64
        &[0x0F, 0x1F, 0x01],             // nop dword ptr [rcx]
    ] {
        let mut guest = Guest::new(&[hint, &[0xF4]].concat());
        guest.set("RCX", DATA);
        guest.set("RAX", 0x55);
        let before = guest.gprs();
        assert_eq!(guest.run().interrupts_delivered, 0, "{hint:02X?}");
        assert_eq!(guest.gprs(), before, "{hint:02X?}");
        let end = KERNEL + hint.len() as u64 + 1;
        assert_eq!(guest.emu.pc, end, "{hint:02X?}");
    }
}
