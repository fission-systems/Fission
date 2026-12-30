//! What ring 3 may not do, and the ways in and out of it.

use super::*;

/// `SYSCALL` to `0x10`/`0x18`, `SYSRET` to `0x33`/`0x2B`.
const STAR: u64 = 0x0020_0010 << 32;

#[test]
fn privileged_instructions_fault_in_ring_3() {
    for (name, code) in [
        ("hlt", &[0xF4][..]),
        ("cli", &[0xFA][..]),
        ("sti", &[0xFB][..]),
        ("lgdt [rcx]", &[0x0F, 0x01, 0x11][..]),
        ("lidt [rcx]", &[0x0F, 0x01, 0x19][..]),
        ("lldt cx", &[0x0F, 0x00, 0xD1][..]),
        ("ltr cx", &[0x0F, 0x00, 0xD9][..]),
        ("lmsw cx", &[0x0F, 0x01, 0xF1][..]),
        ("clts", &[0x0F, 0x06][..]),
        ("mov rax, cr0", &[0x0F, 0x20, 0xC0][..]),
        ("mov cr0, rax", &[0x0F, 0x22, 0xC0][..]),
        ("mov cr3, rax", &[0x0F, 0x22, 0xD8][..]),
        ("mov cr4, rax", &[0x0F, 0x22, 0xE0][..]),
        ("mov cr8, rax", &[0x44, 0x0F, 0x22, 0xC0][..]),
        ("mov rax, dr7", &[0x0F, 0x21, 0xF8][..]),
        ("mov dr0, rax", &[0x0F, 0x23, 0xC0][..]),
        ("invlpg [rcx]", &[0x0F, 0x01, 0x39][..]),
        ("wbinvd", &[0x0F, 0x09][..]),
        ("rdmsr", &[0x0F, 0x32][..]),
        ("wrmsr", &[0x0F, 0x30][..]),
        ("rdpmc", &[0x0F, 0x33][..]),
        ("swapgs", &[0x0F, 0x01, 0xF8][..]),
        ("sysretq", &[0x48, 0x0F, 0x07][..]),
        ("sysexitq", &[0x48, 0x0F, 0x35][..]),
        ("in al, dx", &[0xEC][..]),
        ("in eax, 0x60", &[0xE5, 0x60][..]),
        ("out dx, al", &[0xEE][..]),
        ("insb", &[0x6C][..]),
        ("rep outsb", &[0xF3, 0x6E][..]),
    ] {
        let mut guest = Guest::new(&[]);
        // Without it SYSEXIT faults in ring 0, too.
        guest.machine().cpu.msrs.sysenter_cs = 0x10;
        guest.enter_user(code);
        for register in ["RCX", "RSI", "RDI"] {
            guest.set(register, USER);
        }
        guest.set("RAX", 0);
        guest.set("RDX", 0x3F8);
        let registers = guest.gprs();
        let control = guest.cr0_and_cr4();
        let frame = guest.takes(GP);
        assert_eq!(
            (frame.error_code, frame.rip, frame.cs),
            (Some(0), USER, USER_CS.into()),
            "{name}"
        );
        let mut after = guest.gprs();
        after[4] = frame.rsp;
        assert_eq!(after, registers, "{name}");
        assert_eq!(guest.cr0_and_cr4(), control, "{name}");
        assert!(guest.machine().serial_output().is_empty(), "{name}");
    }
    for (name, code) in [("stac", &[0x0F, 0x01, 0xCB]), ("clac", &[0x0F, 0x01, 0xCA])] {
        let mut guest = Guest::new(&[]);
        guest.enter_user(code);
        assert_eq!(guest.takes(UD).rip, USER, "{name}");
    }
}

#[test]
fn iopl_and_the_permission_bitmap_open_ports_to_ring_3() {
    let code = &[0xB0, 0x41, 0xBA, 0xF8, 0x03, 0x00, 0x00, 0xEE, 0xFF, 0xC2, 0xEE][..] /* mov al, 0x41; mov edx, 0x3F8; out dx, al; inc edx; out dx, al */;
    // The bitmap opens one port.
    let mut guest = Guest::new(&[]);
    {
        let mut m = guest.machine();
        m.bus.write_phys_bytes(TSS + 0x68, &[0xFF; 0x90]).unwrap();
        m.bus.write_phys_u8(TSS + 0x68 + 0x3F8 / 8, 0xFE);
        m.cpu.tr.limit = 0xF7;
    }
    guest.enter_user(code);
    let frame = guest.takes(GP);
    assert_eq!((frame.error_code, frame.rip), (Some(0), USER + 10));
    assert_eq!(guest.machine().serial_output(), b"A");

    // `IOPL` opens all of them, and the interrupt flag.
    let mut guest = Guest::new(&[]);
    guest.enter_user(
        &[
            0xB0, 0x42, 0xBA, 0xF8, 0x03, 0x00, 0x00, 0xEE, 0xFB, 0x90, 0xFA, 0x0F, 0x0B,
        ], /* mov al, 0x42; mov edx, 0x3F8; out dx, al; sti; nop; cli; ud2 */
    );
    guest.set("IOPL", 3);
    guest.takes(UD);
    assert_eq!(guest.machine().serial_output(), b"B");
}

#[test]
fn a_flag_load_in_ring_3_keeps_the_interrupt_flag_and_iopl() {
    #[rustfmt::skip]
    let popf: &[u8] = &[
        0x68, 0x01, 0x32, 0x00, 0x00, // push 0x3201
        0x9D,                         // popfq
        0x0F, 0x0B,                   // ud2
    ];
    #[rustfmt::skip]
    let iret: &[u8] = &[
        0x48, 0x8D, 0x05, 0x11, 0x00, 0x00, 0x00, // lea rax, [rip + after]
        0x6A, 0x2B,                               // push 0x2B
        0x68, 0x00, 0x18, 0x40, 0x00,             // push 0x401800
        0x68, 0x01, 0x32, 0x00, 0x00,             // push 0x3201
        0x6A, 0x33,                               // push 0x33
        0x50,                                     // push rax
        0x48, 0xCF,                               // iretq
        // after: (+0x18)
        0x0F, 0x0B,                               // ud2
    ];
    for code in [popf, iret] {
        let mut guest = Guest::new(&[]);
        guest.enter_user(code);
        guest.set("CF", 0);
        let flags = guest.takes(UD).rflags;
        assert_eq!(flags & 0x3201, 1, "only CF of 0x3201 may be loaded");
    }
    // In ring 0 they are loaded.
    let mut guest = Guest::new(popf);
    assert_eq!(guest.takes(UD).rflags & 0x3201, 0x3201);
}

#[test]
fn ring_3_cannot_return_to_ring_0() {
    #[rustfmt::skip]
    let iret: &[u8] = &[
        0x6A, 0x18,                   // push 0x18
        0x68, 0x00, 0x00, 0x18, 0x00, // push 0x180000
        0x6A, 0x02,                   // push 2
        0x6A, 0x10,                   // push 0x10
        0x68, 0x00, 0x00, 0x10, 0x00, // push 0x100000
        0x48, 0xCF,                   // iretq
    ];
    #[rustfmt::skip]
    let far_return: &[u8] = &[
        0x6A, 0x10,                   // push 0x10
        0x68, 0x00, 0x00, 0x10, 0x00, // push 0x100000
        0x48, 0xCB,                   // retfq
    ];
    for code in [iret, far_return] {
        let mut guest = Guest::new(
            &[0x41, 0xBF, 0x66, 0x06, 0x00, 0x00, 0xF4], /* mov r15d, 0x666; hlt */
        );
        guest.enter_user(code);
        let frame = guest.takes(GP);
        assert_eq!((frame.error_code, frame.cs), (Some(0x10), USER_CS.into()));
        assert_ne!(guest.get("R15"), 0x666);
    }
}

#[test]
fn iretq_and_a_far_return_enter_ring_3() {
    #[rustfmt::skip]
    let iret: &[u8] = &[
        0x6A, 0x2B,                   // push 0x2B
        0x68, 0x00, 0x18, 0x40, 0x00, // push 0x401800
        0x68, 0x02, 0x32, 0x00, 0x00, // push 0x3202
        0x6A, 0x33,                   // push 0x33
        0x68, 0x00, 0x00, 0x40, 0x00, // push 0x400000
        0x48, 0xCF,                   // iretq
    ];
    #[rustfmt::skip]
    let far_return: &[u8] = &[
        0x6A, 0x2B,                   // push 0x2B
        0x68, 0x00, 0x18, 0x40, 0x00, // push 0x401800
        0x6A, 0x33,                   // push 0x33
        0x68, 0x00, 0x00, 0x40, 0x00, // push 0x400000
        0x48, 0xCB,                   // retfq
    ];
    for code in [iret, far_return] {
        let mut guest = Guest::new(code);
        guest.enter_user(&[0x0F, 0x0B] /* ud2 */);
        {
            // Back to ring 0, where the test starts.
            let mut m = guest.machine();
            m.cpu.cs = SegmentCache::flat_64_code(KERNEL_CS, 0);
            m.cpu.ss = SegmentCache::flat_64_data(KERNEL_DS, 0);
        }
        guest.emu.pc = KERNEL;
        guest.set("RSP", KERNEL_STACK);
        let frame = guest.takes(UD);
        assert_eq!((frame.rip, frame.cs), (USER, USER_CS.into()));
        assert_eq!((frame.rsp, frame.ss), (USER_STACK, USER_DS.into()));
        // The kernel's data segments do not leak into ring 3.
        assert_eq!(guest.machine().cpu.ds.selector, 0);
    }
}

#[test]
fn a_far_return_reloads_cs_in_ring_0() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x48, 0x8D, 0x05, 0x05, 0x00, 0x00, 0x00, // lea rax, [rip + after]
        0x6A, 0x10,                               // push 0x10
        0x50,                                     // push rax
        0x48, 0xCB,                               // retfq
        // after: (+0xC)
        0x41, 0x8C, 0xCE,                         // mov r14d, cs
        0x49, 0x89, 0xE5,                         // mov r13, rsp
        0xF4,                                     // hlt
    ];
    let mut guest = Guest::new(code);
    guest.run();
    assert_eq!(guest.halted_in(), None);
    assert_eq!((guest.get("R14"), guest.get("R13")), (0x10, KERNEL_STACK));
}

#[test]
fn syscall_and_sysret_change_the_level_and_keep_the_flags() {
    #[rustfmt::skip]
    let kernel: &[u8] = &[
        0x49, 0x89, 0xCC, // mov r12, rcx
        0x4D, 0x89, 0xDD, // mov r13, r11
        0x41, 0x8C, 0xCE, // mov r14d, cs
        0x9C,             // pushfq
        0x41, 0x5F,       // pop r15
        0x48, 0x0F, 0x07, // sysretq
    ];
    let mut guest = Guest::new(kernel);
    {
        let mut m = guest.machine();
        m.cpu.msrs.lstar = KERNEL;
        m.cpu.msrs.star = STAR;
        m.cpu.msrs.sfmask = 0x200;
    }
    guest.enter_user(
        &[0x31, 0xC0, 0xF9, 0x0F, 0x05, 0x0F, 0x0B], /* xor eax, eax; stc; syscall; ud2 */
    );
    guest.set("IF", 1);
    let frame = guest.takes(UD);
    assert_eq!(guest.get("R12"), USER + 5);
    assert_eq!(guest.get("R13") & 0x241, 0x241, "IF, ZF and CF are saved");
    assert_eq!(guest.get("R14"), 0x10);
    assert_eq!(guest.get("R15") & 0x241, 0x41, "SFMASK clears IF");
    assert_eq!((frame.rip, frame.cs), (USER + 5, USER_CS.into()));
    assert_eq!((frame.rsp, frame.ss), (USER_STACK, USER_DS.into()));
    assert_eq!(frame.rflags & 0x241, 0x241);

    // SYSRET checks its target in ring 0, on the kernel's stack.
    let mut guest = Guest::new(&[0x48, 0x0F, 0x07] /* sysretq */);
    guest.machine().cpu.msrs.star = STAR;
    guest.set("RCX", 1 << 47);
    let frame = guest.takes(GP);
    assert_eq!((frame.rip, frame.cs), (KERNEL, KERNEL_CS.into()));

    // Without EFER.SCE neither exists.
    for code in [
        &[0x0F, 0x05][..],       /* syscall */
        &[0x48, 0x0F, 0x07][..], /* sysretq */
    ] {
        let mut guest = Guest::new(code);
        guest.machine().cpu.msrs.efer &= !1;
        assert_eq!(guest.takes(UD).rip, KERNEL);
    }
}

#[test]
fn sysenter_and_sysexit_change_the_level_and_the_stack() {
    const ENTRY_STACK: u64 = KERNEL_STACK - 0x100;
    const RETURN_STACK: u64 = USER_STACK - 0x40;
    #[rustfmt::skip]
    let kernel: &[u8] = &[
        0x49, 0x89, 0xE0,             // mov r8, rsp
        0x41, 0x8C, 0xCE,             // mov r14d, cs
        0x41, 0x8C, 0xD5,             // mov r13d, ss
        0x9C,                         // pushfq
        0x41, 0x5F,                   // pop r15
        0xB9, 0xC0, 0x17, 0x40, 0x00, // mov ecx, 0x4017C0
        0xBA, 0x03, 0x00, 0x40, 0x00, // mov edx, 0x400003
        0x48, 0x0F, 0x35,             // sysexitq
    ];
    let program = |guest: &Guest, cs, eip| {
        let mut m = guest.machine();
        m.cpu.msrs.sysenter_cs = cs;
        m.cpu.msrs.sysenter_esp = ENTRY_STACK;
        m.cpu.msrs.sysenter_eip = eip;
    };
    let mut guest = Guest::new(kernel);
    program(&guest, 0x10, KERNEL);
    guest.enter_user(
        &[0xF9, 0x0F, 0x34, 0x0F, 0x0B], /* stc; sysenter; ud2 */
    );
    guest.set("IF", 1);
    let frame = guest.takes(UD);
    assert_eq!(guest.get("R8"), ENTRY_STACK);
    assert_eq!((guest.get("R14"), guest.get("R13")), (0x10, 0x18));
    assert_eq!(guest.get("R15") & 0x201, 1, "IF is cleared, CF is not");
    assert_eq!((frame.rip, frame.cs), (USER + 3, USER_CS.into()));
    assert_eq!((frame.rsp, frame.ss), (RETURN_STACK, 0x3B));
    assert_eq!(frame.rflags & 0x201, 1, "SYSEXIT loads no flags");

    // Without IA32_SYSENTER_CS both are refused, and so is an address outside
    // the address space.
    for (code, cs, rcx, rdx) in [
        (&[0x0F, 0x34][..] /* sysenter */, 3, USER, USER),
        (&[0x48, 0x0F, 0x35][..] /* sysexitq */, 0, USER, USER),
        (&[0x48, 0x0F, 0x35][..], 0x10, 1 << 47, USER),
        (&[0x48, 0x0F, 0x35][..], 0x10, USER, 1 << 47),
    ] {
        let mut guest = Guest::new(code);
        program(&guest, cs, KERNEL);
        guest.set("RCX", rcx);
        guest.set("RDX", rdx);
        let frame = guest.takes(GP);
        assert_eq!((frame.rip, frame.cs), (KERNEL, KERNEL_CS.into()));
    }
}

/// The selectors are computed in 16 bits (#3365).
#[test]
fn entry_selectors_wrap_at_the_top_of_the_table() {
    for (code, cs, ss) in [
        (&[0x0F, 0x05, 0xF4][..] /* syscall; hlt */, 0xFFF8, 0),
        (&[0x48, 0x0F, 0x07][..] /* sysretq */, 0x000B, 3),
        (&[0x0F, 0x34, 0xF4][..] /* sysenter; hlt */, 0xFFF8, 0),
        (&[0x48, 0x0F, 0x35][..] /* sysexitq */, 0x001B, 0x23),
    ] {
        let mut guest = Guest::new(code);
        {
            let mut m = guest.machine();
            m.cpu.msrs.star = 0xFFF8_FFF8 << 32;
            m.cpu.msrs.lstar = KERNEL + 2;
            m.cpu.msrs.sysenter_cs = 0xFFF8;
            m.cpu.msrs.sysenter_eip = KERNEL + 2;
            m.cpu.msrs.sysenter_esp = KERNEL_STACK;
        }
        for register in ["RCX", "RDX"] {
            guest.set(register, USER);
        }
        guest.try_run(1).unwrap();
        let m = guest.machine();
        assert_eq!(
            (m.cpu.cs.selector, m.cpu.ss.selector),
            (cs, ss),
            "{code:X?}"
        );
    }
}
