//! Delivery of exceptions and interrupts: the stack, the frame, the error
//! code, and what happens when the delivery itself faults.

use super::*;

const RF: u64 = 1 << 16;
const NON_CANONICAL: u64 = 1 << 47;

#[test]
fn a_page_fault_handler_finds_the_address_in_cr2() {
    let mut guest = Guest::new(
        &[0xB9, 0x23, 0x01, 0x20, 0x00, 0x44, 0x8B, 0x01], /* mov ecx, 0x200123; mov r8d, [rcx] */
    );
    guest.handler(
        PF,
        &[0x41, 0x0F, 0x20, 0xD6, 0xF4], /* mov r14, cr2; hlt */
    );
    assert_eq!(guest.run().interrupts_delivered, 1);
    assert_eq!(guest.get("R14"), DATA + 0x123);
    assert_eq!(guest.get("CR2"), DATA + 0x123);
}

#[test]
fn a_fault_in_ring_3_arrives_on_the_ring_0_stack() {
    let user = &[0xB9, 0x10, 0x00, 0x20, 0x00, 0x48, 0x8B, 0x01, 0xCD, 0x80][..] /* mov ecx, 0x200010; mov rax, [rcx]; int 0x80 */;
    let mut guest = Guest::new(&[]);
    guest.enter_user(user);
    let frame = guest.takes(PF);
    assert_eq!(guest.get("RSP"), RING0_STACK - 48);
    assert_eq!(guest.machine().cpu.cpl(), 0);
    assert_eq!(
        frame,
        Frame {
            error_code: Some(4),
            rip: USER + 5,
            cs: USER_CS.into(),
            rflags: RF | 2,
            rsp: USER_STACK,
            ss: USER_DS.into(),
        }
    );

    // With a handler that maps the page, the load completes in ring 3.
    let mut guest = Guest::new(&[]);
    guest.handler(PF, DEMAND_PAGING);
    guest.gate(0x80, HANDLERS + 0x80 * HANDLER_SIZE, 3, 0);
    guest
        .machine()
        .bus
        .write_phys_u64(DATA_FRAMES + 0x10, 0xCAFE_BABE);
    guest.enter_user(user);
    let frame = guest.takes(0x80);
    assert_eq!(guest.get("RAX"), 0xCAFE_BABE);
    assert_eq!((frame.rip, frame.cs), (USER + 10, USER_CS.into()));
    assert_eq!((frame.rsp, frame.ss), (USER_STACK, USER_DS.into()));
}

#[test]
fn interrupts_in_ring_3_are_all_delivered_and_return() {
    let mut guest = Guest::new(&[]);
    #[rustfmt::skip]
    let handler: &[u8] = &[
        0x50,                                     // push rax
        0xFF, 0x04, 0x25, 0x00, 0x80, 0x17, 0x00, // inc dword ptr [0x178000]
        0xB8, 0xB0, 0x00, 0xE0, 0xFE,             // mov eax, 0xFEE000B0
        0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,       // mov dword ptr [rax], 0
        0x58,                                     // pop rax
        0x48, 0xCF,                               // iretq
    ];
    guest.handler(0x45, handler);
    guest.handler(0x66, handler);
    guest.gate(0x80, HANDLERS + 0x80 * HANDLER_SIZE, 3, 0);
    #[rustfmt::skip]
    let user: &[u8] = &[
        // next: (+0x0)
        0xFF, 0xC3,       // inc ebx
        0x83, 0xFB, 0x64, // cmp ebx, 100
        0x75, 0xF9,       // jne next
        0xCD, 0x80,       // int 0x80
    ];
    guest.enter_user(user);
    guest.set("RBX", 0);
    guest.set("IF", 1);
    guest.raise(0x45);
    guest.raise(0x66);
    let frame = guest.takes(0x80);
    assert_eq!(guest.phys_u64(0x17_8000), 2);
    assert_eq!((guest.get("RBX"), frame.rsp), (100, USER_STACK));
}

#[test]
fn software_interrupts_and_undefined_instructions_reach_their_vectors() {
    for (name, code, vector, returns_behind) in [
        ("int3", &[0xCC][..], BP, 1),
        ("int 0x80", &[0xCD, 0x80][..], 0x80, 2),
        ("int1", &[0xF1][..] /* .byte 0xF1 */, DB, 1),
        ("ud2", &[0x0F, 0x0B][..], UD, 0),
        (
            "ud1",
            &[0x0F, 0xB9, 0x01][..], /* ud1 eax, [rcx] */
            UD,
            0,
        ),
        (
            "push cs, 32-bit code",
            &[0x0E][..], /* .byte 0x0E */
            UD,
            0,
        ),
        (
            "lock hlt",
            &[0xF0, 0xF4][..], /* .byte 0xF0, 0xF4 */
            UD,
            0,
        ),
    ] {
        let mut guest = Guest::new(code);
        let frame = guest.takes(vector);
        assert_eq!(frame.rip, KERNEL + returns_behind, "{name}");
        assert_eq!(frame.rsp, KERNEL_STACK, "{name}");
        assert_eq!(frame.rflags & RF != 0, returns_behind == 0, "{name}");
    }
}

#[test]
fn a_refused_int_n_faults_at_the_instruction() {
    // Ring 3 through a gate of ring 0.
    let mut guest = Guest::new(&[]);
    guest.enter_user(&[0xCD, 0x21] /* int 0x21 */);
    let frame = guest.takes(GP);
    assert_eq!((frame.error_code, frame.rip), (Some(0x21 * 8 + 2), USER));

    // Past the end of the IDT, by an instruction and by a device.
    let mut guest = Guest::new(&[0xCD, 0x81] /* int 0x81 */);
    guest.machine().cpu.idtr.limit = 0x80F;
    let frame = guest.takes(GP);
    assert_eq!((frame.error_code, frame.rip), (Some(0x81 * 8 + 2), KERNEL));
    let mut guest = Guest::new(&[0x90] /* nop */);
    guest.machine().cpu.idtr.limit = 0x1FF;
    guest.set("IF", 1);
    guest.raise(0x45);
    let frame = guest.takes(GP);
    assert_eq!((frame.error_code, frame.rip), (Some(0x45 * 8 + 3), KERNEL));

    // A gate that is not present.
    let mut guest = Guest::new(&[0xCD, 0x81] /* int 0x81 */);
    guest.machine().bus.write_phys_u8(IDT + 0x81 * 16 + 5, 0x0E);
    let frame = guest.takes(NP);
    assert_eq!((frame.error_code, frame.rip), (Some(0x81 * 8 + 2), KERNEL));
}

/// SDM, volume 3, interrupt 13: more than 15 bytes raise `#GP(0)`. Both ways to
/// find out are here: the runner's own decoder, whose `0F 01` asked for a 16th
/// byte without end, and the lifter.
#[test]
fn an_instruction_of_16_bytes_is_a_protection_fault() {
    let smsw = &[0x0F, 0x01, 0xE0][..]; // smsw eax
    let mov = &[0x48, 0xB8, 8, 7, 6, 5, 4, 3, 2, 1][..]; // mov rax, 0x0102030405060708
    for (name, instruction, prefix) in [("smsw", smsw, 0x66), ("mov", mov, 0x3E)] {
        let padded = |len: usize| {
            let mut code = vec![prefix; len - instruction.len()];
            code.extend(instruction);
            code.push(0xF4); // hlt, which ring 3 may not
            code
        };
        let mut guest = Guest::new(&padded(16));
        let frame = guest.takes(GP);
        assert_eq!((frame.error_code, frame.rip), (Some(0), KERNEL), "{name}");
        let mut guest = Guest::new(&[]);
        guest.enter_user(&padded(16));
        let frame = guest.takes(GP);
        assert_eq!((frame.error_code, frame.rip), (Some(0), USER), "{name}");

        let mut guest = Guest::new(&padded(15));
        guest.run();
        assert_eq!(guest.emu.pc, KERNEL + 16, "{name}");
        let mut guest = Guest::new(&[]);
        guest.enter_user(&padded(15));
        assert_eq!(guest.takes(GP).rip, USER + 15, "{name}");
        if name == "mov" {
            assert_eq!(guest.get("RAX"), 0x0102_0304_0506_0708);
        }
    }
    // The last byte that may be there decides nothing: `0F 01` with any other.
    for third in 0..=255 {
        let mut code = vec![0x66; 13];
        code.extend([0x0F, 0x01, third]);
        let frame = Guest::new(&code).takes(GP);
        assert_eq!(
            (frame.error_code, frame.rip),
            (Some(0), KERNEL),
            "{third:#x}"
        );
    }
}

/// The last 64 KiB of the address space are addresses like any other. A direct
/// branch there was taken for one to itself and ran for ever.
#[test]
fn a_branch_below_address_zero_goes_to_the_top_of_the_address_space() {
    const TARGET: u64 = 0xFFFF_FFFF_FFFF_FFF8;
    for (name, code) in [
        ("jmp", &[0xEB, 0xF4][..]),
        ("jg", &[0x7F, 0xF4][..]),
        ("call", &[0xE8, 0xF1, 0xFF, 0xFF, 0xFF][..]),
    ] {
        let mut guest = Guest::new(&[]);
        guest.machine().bus.load_phys_bytes(2, code).unwrap();
        guest.emu.pc = 2;
        for flag in ["ZF", "SF", "OF"] {
            guest.set(flag, 0);
        }
        // Nothing is mapped there, so the fetch faults.
        let frame = guest.takes(PF);
        assert_eq!(
            (frame.error_code, frame.rip),
            (Some(0x10), TARGET),
            "{name}"
        );
        assert_eq!(guest.get("CR2"), TARGET, "{name}");
    }
}

#[test]
fn a_non_canonical_address_is_a_protection_or_stack_fault() {
    for (name, code, vector) in [
        (
            "load",
            &[0x48, 0x8B, 0x01][..], /* mov rax, [rcx] */
            GP,
        ),
        (
            "store",
            &[0x48, 0x89, 0x01][..], /* mov [rcx], rax */
            GP,
        ),
        ("jmp", &[0xFF, 0xE1][..] /* jmp rcx */, GP),
        ("call", &[0xFF, 0xD1][..] /* call rcx */, GP),
        ("ret", &[0xC3][..], GP),
        ("lgdt", &[0x0F, 0x01, 0x11][..] /* lgdt [rcx] */, GP),
        (
            "rbp operand",
            &[0x48, 0x8B, 0x45, 0x00][..], /* mov rax, [rbp] */
            SS,
        ),
        (
            "rsp operand",
            &[0x48, 0x8B, 0x84, 0x24, 0xFF, 0xFF, 0xFF, 0x7F][..], /* mov rax, [rsp + 0x7FFFFFFF] */
            SS,
        ),
        ("push", &[0x50][..] /* push rax */, SS),
        ("pushfq", &[0x9C][..], SS),
    ] {
        let mut guest = Guest::new(code);
        guest.set("RCX", NON_CANONICAL);
        guest.set("RBP", NON_CANONICAL);
        if name.starts_with("push") || name.starts_with("rsp") {
            // The top of the lower half: only what is above it is refused.
            guest.set(
                "RSP",
                NON_CANONICAL + 8 * u64::from(name.starts_with("push")),
            );
        }
        guest
            .machine()
            .bus
            .write_phys_u64(KERNEL_STACK, NON_CANONICAL);
        guest.gate(SS, HANDLERS + u64::from(SS) * HANDLER_SIZE, 0, 1);
        let rsp = guest.get("RSP");
        let frame = guest.takes(vector);
        assert_eq!(
            (frame.error_code, frame.rip, frame.rsp),
            (Some(0), KERNEL, rsp),
            "{name}"
        );
    }
}

/// All of an access is held against the address range before any of its pages
/// is looked for. None is mapped here.
#[test]
fn an_access_across_the_last_address_is_not_a_page_fault() {
    for (code, vector) in [
        (&[0xAF][..], GP),               // scasd
        (&[0x48, 0x89, 0x07], GP),       // mov [rdi], rax
        (&[0x01, 0x07], GP),             // add [rdi], eax
        (&[0x0F, 0x01, 0x17], GP),       // lgdt [rdi]
        (&[0x48, 0x8B, 0x45, 0x00], SS), // mov rax, [rbp]
    ] {
        let mut guest = Guest::new(code);
        guest.set("RDI", NON_CANONICAL - 1);
        guest.set("RBP", NON_CANONICAL - 1);
        let frame = guest.takes(vector);
        assert_eq!(
            (frame.error_code, frame.rip),
            (Some(0), KERNEL),
            "{code:02X?}"
        );
        assert_eq!(guest.get("CR2"), 0, "{code:02X?}");
    }
}

/// Ring 3 code that faults while `RSP0` points at a page that is not there.
fn undeliverable() -> Guest {
    let mut guest = Guest::new(&[]);
    guest.machine().bus.write_phys_u64(TSS + 4, DATA + 0x1000);
    guest.enter_user(
        &[0x90, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x20, 0x00], /* nop; mov rax, [0x200000] */
    );
    guest
}

#[test]
fn a_fault_while_delivering_a_page_fault_is_a_double_fault() {
    let mut guest = undeliverable();
    guest.gate(DF, HANDLERS + u64::from(DF) * HANDLER_SIZE, 0, 1);
    let frame = guest.takes(DF);
    assert_eq!(frame.error_code, Some(0));
    assert_eq!((frame.rip, frame.cs), (USER + 1, USER_CS.into()));
    assert_eq!(guest.get("RSP"), IST1_STACK - 48);
    // The second fault's address: `SS` is pushed first, at the top.
    assert_eq!(guest.get("CR2"), DATA + 0x1000 - 8);

    // Where a page ends within the frame, the first word below it.
    let mut guest = undeliverable();
    guest.machine().bus.write_phys_u64(TSS + 4, DATA + 0x1010);
    guest.map_data(1, PRESENT | WRITABLE);
    guest.gate(DF, HANDLERS + u64::from(DF) * HANDLER_SIZE, 0, 1);
    guest.takes(DF);
    assert_eq!(guest.get("CR2"), DATA + 0x1000 - 8);

    // An interrupt that cannot be delivered is not lost either.
    let mut guest = undeliverable();
    guest.gate(DF, HANDLERS + u64::from(DF) * HANDLER_SIZE, 0, 1);
    guest.set("IF", 1);
    guest.raise(0x45);
    let frame = guest.takes(DF);
    assert_eq!((frame.rip, frame.rsp), (USER, USER_STACK));
}

#[test]
fn a_triple_fault_stops_the_run_and_changes_nothing_else() {
    let mut guest = undeliverable();
    let registers = guest.gprs();
    let stats = guest.run();
    assert!(stats.triple_faulted);
    assert_eq!(stats.interrupts_delivered, 0);
    assert_eq!((guest.emu.pc, guest.gprs()), (USER + 1, registers));
    let m = guest.machine();
    assert_eq!((m.cpu.cs.selector, m.cpu.ss.selector), (USER_CS, USER_DS));
}

#[test]
fn iretq_from_a_missing_stack_page_faults_and_then_completes() {
    let code = &[0xBC, 0xF0, 0x0F, 0x20, 0x00, 0x48, 0xCF, 0x90, 0xF4][..] /* mov esp, 0x200FF0; iretq; nop; hlt */;
    let mut guest = Guest::new(code);
    guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
    let frame = guest.takes(PF);
    assert_eq!((frame.error_code, frame.rip), (Some(0), KERNEL + 5));
    assert_eq!(frame.rsp, DATA + 0xFF0);

    let mut guest = Guest::new(code);
    guest.handler(PF, DEMAND_PAGING);
    guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
    let back = [
        KERNEL + 7,
        KERNEL_CS.into(),
        0x81,
        KERNEL_STACK,
        KERNEL_DS.into(),
    ];
    for (index, word) in back.into_iter().enumerate() {
        let at = DATA_FRAMES + 0xFF0 + index as u64 * 8;
        guest.machine().bus.write_phys_u64(at, word);
    }
    assert_eq!(guest.run().interrupts_delivered, 2);
    assert_eq!((guest.emu.pc, guest.get("RSP")), (KERNEL + 9, KERNEL_STACK));
    assert_eq!((guest.get("CF"), guest.get("SF")), (1, 1));
}

#[test]
fn sti_and_a_load_of_ss_hold_interrupts_for_one_instruction() {
    // Pending before `sti; hlt`: taken earlier, the halt would never end.
    let mut guest = Guest::new(
        &[0x49, 0x89, 0xE6, 0xFB, 0xF4, 0x49, 0x89, 0xE5, 0xFA, 0xF4], /* mov r14, rsp; sti; hlt; mov r13, rsp; cli; hlt */
    );
    guest.handler(
        0x45,
        &[0x4C, 0x8B, 0x24, 0x24, 0x48, 0xCF], /* mov r12, [rsp]; iretq */
    );
    guest.raise(0x45);
    assert_eq!(guest.run().interrupts_delivered, 1);
    assert_eq!(guest.get("R12"), KERNEL + 5);
    assert_eq!(guest.get("R13"), guest.get("R14"));

    // `mov ss` and the `mov rsp` behind it belong together.
    let mut guest = Guest::new(
        &[
            0xB8, 0x18, 0x00, 0x00, 0x00, 0xFB, 0x8E, 0xD0, 0xBC, 0x00, 0x50, 0x17, 0x00, 0x90,
            0xF4,
        ], /* mov eax, 0x18; sti; mov ss, eax; mov esp, 0x175000; nop; hlt */
    );
    guest.raise(0x45);
    let frame = guest.takes(0x45);
    assert_eq!((frame.rip, frame.rsp), (KERNEL + 13, 0x17_5000));
}

#[test]
fn a_timer_interrupt_comes_through_the_pic_and_wakes_the_processor() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB0, 0x11,             // mov al, 0x11
        0xE6, 0x20,             // out 0x20, al
        0xE6, 0xA0,             // out 0xA0, al
        0xB0, 0x20,             // mov al, 0x20
        0xE6, 0x21,             // out 0x21, al
        0xB0, 0x28,             // mov al, 0x28
        0xE6, 0xA1,             // out 0xA1, al
        0xB0, 0x04,             // mov al, 4
        0xE6, 0x21,             // out 0x21, al
        0xB0, 0x02,             // mov al, 2
        0xE6, 0xA1,             // out 0xA1, al
        0xB0, 0x01,             // mov al, 1
        0xE6, 0x21,             // out 0x21, al
        0xE6, 0xA1,             // out 0xA1, al
        0xB0, 0xFE,             // mov al, 0xFE
        0xE6, 0x21,             // out 0x21, al
        0xB0, 0xFF,             // mov al, 0xFF
        0xE6, 0xA1,             // out 0xA1, al
        0xB0, 0x34,             // mov al, 0x34
        0xE6, 0x43,             // out 0x43, al
        0xB0, 0x10,             // mov al, 0x10
        0xE6, 0x40,             // out 0x40, al
        0xB0, 0x00,             // mov al, 0
        0xE6, 0x40,             // out 0x40, al
        0xFB,                   // sti
        0xF4,                   // hlt
        0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
        0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xEF,             // out dx, ax
        0xF4,                   // hlt
    ];
    let mut guest = Guest::new(code);
    #[rustfmt::skip]
    let handler: &[u8] = &[
        0x66, 0xBA, 0xF8, 0x03,                        // mov dx, 0x3F8
        0xB0, 0x21,                                    // mov al, 0x21
        0xEE,                                          // out dx, al
        0xB0, 0x20,                                    // mov al, 0x20
        0xE6, 0x20,                                    // out 0x20, al
        0xFA,                                          // cli
        0x48, 0x81, 0x64, 0x24, 0x10, 0xFF, 0xFD, 0xFF, 0xFF, // and qword ptr [rsp + 16], -0x201
        0x48, 0xCF,                                    // iretq
    ];
    guest.handler(0x20, handler);
    let stats = guest.run();
    assert!(stats.powered_off);
    assert_eq!(stats.interrupts_delivered, 1);
    assert_eq!(stats.serial_output, b"!");
}
