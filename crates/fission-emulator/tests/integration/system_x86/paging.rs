//! Translation as the guest sees it: permissions, error codes, fetches, the
//! accessed and dirty bits, and when a changed entry takes effect.

use super::*;

#[test]
fn a_remapped_page_is_seen_after_each_way_to_flush() {
    let reload_cr3 = &[0x0F, 0x20, 0xD8, 0x0F, 0x22, 0xD8][..] /* mov rax, cr3; mov cr3, rax */;
    let invlpg = &[0x0F, 0x01, 0x39][..] /* invlpg [rcx] */;
    #[rustfmt::skip]
    let toggle_pge: &[u8] = &[
        0x0F, 0x20, 0xE0,                   // mov rax, cr4
        0x48, 0x35, 0x80, 0x00, 0x00, 0x00, // xor rax, 0x80
        0x0F, 0x22, 0xE0,                   // mov cr4, rax
        0x48, 0x35, 0x80, 0x00, 0x00, 0x00, // xor rax, 0x80
        0x0F, 0x22, 0xE0,                   // mov cr4, rax
    ];
    for (name, flush) in [
        ("mov cr3 with the same value", reload_cr3),
        ("invlpg", invlpg),
        ("CR4.PGE", toggle_pge),
    ] {
        let mut code = Vec::new();
        code.extend_from_slice(&[0xB9, 0x00, 0x00, 0x20, 0x00, 0x4C, 0x8B, 0x01] /* mov ecx, 0x200000; mov r8, [rcx] */);
        code.extend_from_slice(&[
            0x48, 0xC7, 0x04, 0x25, 0x00, 0x40, 0x00, 0x00, 0x03, 0x10, 0x30, 0x00,
        ] /* mov qword ptr [0x4000], 0x301003 */);
        code.extend_from_slice(flush);
        code.extend_from_slice(&[0x4C, 0x8B, 0x09, 0xF4] /* mov r9, [rcx]; hlt */);
        let mut guest = Guest::new(&code);
        guest.map_data(0, PRESENT | WRITABLE);
        {
            let mut m = guest.machine();
            m.bus.write_phys_u64(DATA_FRAMES, 0xAAAA);
            m.bus.write_phys_u64(DATA_FRAMES + 0x1000, 0xBBBB);
        }
        guest.run();
        assert_eq!(
            (guest.get("R8"), guest.get("R9")),
            (0xAAAA, 0xBBBB),
            "{name}"
        );
    }
}

#[test]
fn invlpg_drops_the_whole_large_page() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x00, 0x10, 0x60, 0x00,                  // mov ecx, 0x601000
        0x4C, 0x8B, 0x01,                              // mov r8, [rcx]
        0x48, 0xC7, 0x04, 0x25, 0x18, 0x30, 0x00, 0x00, 0x83, 0x00, 0x80, 0x00, // mov qword ptr [0x3018], 0x800083
        0x0F, 0x01, 0xB9, 0x00, 0xF0, 0xFF, 0xFF,      // invlpg [rcx - 0x1000]
        0x4C, 0x8B, 0x09,                              // mov r9, [rcx]
        0xF4,                                          // hlt
    ];
    let mut guest = Guest::new(code);
    {
        let mut m = guest.machine();
        m.bus
            .write_phys_u64(PD + 24, 0x60_0000 | LARGE | WRITABLE | PRESENT);
        m.bus.write_phys_u64(0x60_1000, 0xAAAA);
        m.bus.write_phys_u64(0x80_1000, 0xBBBB);
    }
    guest.run();
    assert_eq!((guest.get("R8"), guest.get("R9")), (0xAAAA, 0xBBBB));
}

#[test]
fn a_write_after_a_read_sets_the_dirty_bit() {
    let mut guest = Guest::new(
        &[
            0xB9, 0x00, 0x00, 0x20, 0x00, 0x48, 0x8B, 0x01, 0x4C, 0x8B, 0x04, 0x25, 0x00, 0x40,
            0x00, 0x00, 0x48, 0x89, 0x01, 0xF4,
        ], /* mov ecx, 0x200000; mov rax, [rcx]; mov r8, [0x4000]; mov [rcx], rax; hlt */
    );
    guest.map_data(0, PRESENT | WRITABLE);
    guest.run();
    assert_eq!(guest.get("R8") & 0x60, 0x20, "read: accessed, not dirty");
    assert_eq!(guest.phys_u64(DATA_PT) & 0x60, 0x60);
}

#[test]
fn write_protection_follows_cr0_wp() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x00, 0x00, 0x20, 0x00,             // mov ecx, 0x200000
        0x0F, 0x20, 0xC0,                         // mov rax, cr0
        0x48, 0x0F, 0xBA, 0xF0, 0x10,             // btr rax, 16
        0x0F, 0x22, 0xC0,                         // mov cr0, rax
        0x48, 0xC7, 0x01, 0x77, 0x00, 0x00, 0x00, // mov qword ptr [rcx], 0x77
        0x48, 0x0F, 0xBA, 0xE8, 0x10,             // bts rax, 16
        0x0F, 0x22, 0xC0,                         // mov cr0, rax
        0x48, 0xC7, 0x01, 0x88, 0x00, 0x00, 0x00, // mov qword ptr [rcx], 0x88
    ];
    let mut guest = Guest::new(code);
    guest.map_data(0, PRESENT);
    let frame = guest.takes(PF);
    assert_eq!(frame.error_code, Some(3));
    assert_eq!(guest.phys_u64(DATA_FRAMES), 0x77);
}

#[test]
fn a_fetch_is_checked_as_a_fetch() {
    const FETCH: u64 = 0x10;
    let user = PRESENT | WRITABLE | USER_PAGE;
    for (name, entry, smep, error_code) in [
        ("not present", 0, false, Some(FETCH)),
        (
            "no-execute",
            PRESENT | WRITABLE | NO_EXECUTE,
            false,
            Some(FETCH | 1),
        ),
        ("user page under SMEP", user, true, Some(FETCH | 1)),
        ("user page", user, false, None),
        ("read-only", PRESENT, true, None),
    ] {
        let mut guest = Guest::new(
            &[0xB9, 0x00, 0x00, 0x20, 0x00, 0xFF, 0xE1], /* mov ecx, 0x200000; jmp rcx */
        );
        if entry != 0 {
            guest.map_data(0, entry);
        }
        let landing = &[0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x0B][..] /* mov eax, 1; ud2 */;
        guest
            .machine()
            .bus
            .load_phys_bytes(DATA_FRAMES, landing)
            .unwrap();
        guest.machine().cpu.cr4 |= u64::from(smep) << 20;
        guest.set("RAX", 0);
        guest.run();
        if error_code.is_none() {
            assert_eq!(guest.halted_in(), Some(UD), "{name}");
            continue;
        }
        assert_eq!(guest.halted_in(), Some(PF), "{name}");
        let frame = guest.frame(true);
        assert_eq!((frame.error_code, frame.rip), (error_code, DATA), "{name}");
        assert_eq!((guest.get("RAX"), guest.get("CR2")), (0, DATA), "{name}");
    }

    // Ring 3 in a supervisor page.
    let mut guest = Guest::new(&[0xF4] /* hlt */);
    guest.enter_user(
        &[0xB9, 0x00, 0x00, 0x10, 0x00, 0xFF, 0xE1], /* mov ecx, 0x100000; jmp rcx */
    );
    let frame = guest.takes(PF);
    assert_eq!((frame.error_code, frame.rip), (Some(FETCH | 5), KERNEL));
}

#[test]
fn a_fetch_reads_no_further_than_the_instruction() {
    // The last byte of a page, with nothing mapped behind it.
    let mut guest = Guest::new(
        &[0xB9, 0xFA, 0x0F, 0x20, 0x00, 0xFF, 0xE1], /* mov ecx, 0x200FFA; jmp rcx */
    );
    guest.map_data(0, PRESENT | WRITABLE);
    let end = &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xF4][..] /* mov eax, 1; hlt */;
    guest
        .machine()
        .bus
        .load_phys_bytes(DATA_FRAMES + 0xFFA, end)
        .unwrap();
    assert_eq!(guest.run().interrupts_delivered, 0);
    assert_eq!((guest.emu.pc, guest.get("RAX")), (DATA + 0x1000, 1));

    // An instruction that does go on there faults, and then runs.
    let mut guest = Guest::new(
        &[0xB9, 0xFE, 0x0F, 0x20, 0x00, 0xFF, 0xE1], /* mov ecx, 0x200FFE; jmp rcx */
    );
    guest.map_data(0, PRESENT | WRITABLE);
    guest
        .machine()
        .bus
        .load_phys_bytes(DATA_FRAMES + 0xFFE, end)
        .unwrap();
    guest.handler(
        PF,
        &[
            0x41, 0x0F, 0x20, 0xD6, 0x4C, 0x8B, 0x2C, 0x24, 0x4C, 0x8B, 0x64, 0x24, 0x08, 0xF4,
        ], /* mov r14, cr2; mov r13, [rsp]; mov r12, [rsp + 8]; hlt */
    );
    guest.run();
    assert_eq!(guest.get("R14"), DATA + 0x1000);
    assert_eq!((guest.get("R13"), guest.get("R12")), (0x10, DATA + 0xFFE));

    guest.handler(PF, DEMAND_PAGING);
    guest.machine().cpu.halted = false;
    guest.emu.pc = KERNEL;
    guest.set("RSP", KERNEL_STACK);
    assert_eq!(guest.run().interrupts_delivered, 1);
    assert_eq!((guest.emu.pc, guest.get("RAX")), (DATA + 0x1004, 1));
}

#[test]
fn code_that_changes_runs_as_it_now_is() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xBB, 0x02, 0x00, 0x00, 0x00,                  // mov ebx, 2
        // again: (+0x5)
        0xB8, 0x01, 0x00, 0x00, 0x00,                  // mov eax, 1
        0xC7, 0x05, 0xF2, 0xFF, 0xFF, 0xFF, 0x05, 0x00, 0x00, 0x00, // mov dword ptr [rip + again + 1], 5
        0xFF, 0xCB,                                    // dec ebx
        0x75, 0xED,                                    // jne again
        0xF4,                                          // hlt
    ];
    let mut guest = Guest::new(code);
    guest.run();
    assert_eq!(guest.get("RAX"), 5);
}

#[test]
fn smap_is_opened_by_the_ac_flag_only() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x0F, 0x20, 0xE0,             // mov rax, cr4
        0x48, 0x0F, 0xBA, 0xE8, 0x15, // bts rax, 21
        0x0F, 0x22, 0xE0,             // mov cr4, rax
        0xB9, 0x00, 0x00, 0x20, 0x00, // mov ecx, 0x200000
        0x0F, 0x01, 0xCB,             // stac
        0x9C,                         // pushfq
        0x41, 0x5A,                   // pop r10
        0x4C, 0x8B, 0x01,             // mov r8, [rcx]
        0x0F, 0x01, 0xCA,             // clac
        0x9C,                         // pushfq
        0x41, 0x5B,                   // pop r11
        0x68, 0x02, 0x00, 0x04, 0x00, // push 0x40002
        0x9D,                         // popfq
        0x4C, 0x8B, 0x09,             // mov r9, [rcx]
        0x0F, 0x01, 0xCA,             // clac
        0x4C, 0x8B, 0x21,             // mov r12, [rcx]
    ];
    let mut guest = Guest::new(code);
    guest.map_data(0, PRESENT | WRITABLE | USER_PAGE);
    guest.machine().bus.write_phys_u64(DATA_FRAMES, 0x5EC2E7);
    guest.set("R12", 0);
    let frame = guest.takes(PF);
    assert_eq!((guest.get("R8"), guest.get("R9")), (0x5EC2E7, 0x5EC2E7));
    assert_ne!(guest.get("R10") & 0x4_0000, 0);
    assert_eq!(guest.get("R11") & 0x4_0000, 0);
    assert_eq!((frame.error_code, guest.get("R12")), (Some(1), 0));
}

#[test]
fn paging_cannot_be_switched_off_in_64_bit_mode() {
    let mut guest = Guest::new(&[
        0x0F, 0x20, 0xC0, 0x48, 0x0F, 0xBA, 0xF0, 0x1F, 0x0F, 0x22, 0xC0,
    ] /* mov rax, cr0; btr rax, 31; mov cr0, rax */);
    let frame = guest.takes(GP);
    assert_eq!((frame.error_code, frame.rip), (Some(0), KERNEL + 8));
}

/// An interrupt frame is pushed by the level of its handler, whose accesses
/// `RFLAGS.AC` lets through; those to the descriptor tables it never does.
#[test]
fn smap_covers_the_frame_of_an_interrupt() {
    const SMAP: u64 = 1 << 21;
    for (code, vector) in [
        (&[0x0F, 0x01, 0xCB, 0xCC][..], BP), // stac; int3
        (&[0xCC], DF),                       // int3
    ] {
        let mut guest = Guest::new(code);
        guest.map_data(0, PRESENT | WRITABLE | USER_PAGE);
        guest.gate(DF, HANDLERS + u64::from(DF) * HANDLER_SIZE, 0, 1);
        guest.machine().cpu.cr4 |= SMAP;
        guest.set("RSP", DATA + 0x800);
        guest.run();
        assert_eq!(guest.halted_in(), Some(vector));
        let pushed = guest.phys_u64(DATA_FRAMES + 0x7F0) == DATA + 0x800;
        assert_eq!(pushed, vector == BP, "the RSP of the frame");
    }
    // The GDT in a user page.
    let mut guest = Guest::new(&[0x0F, 0x01, 0xCB, 0xCC] /* stac; int3 */);
    guest.map_data(0, PRESENT | WRITABLE | USER_PAGE);
    {
        let mut m = guest.machine();
        for (at, descriptor) in (DATA_FRAMES..).step_by(8).zip(DESCRIPTORS) {
            m.bus.write_phys_u64(at, descriptor);
        }
        m.cpu.gdtr.base = DATA;
        m.cpu.cr4 |= SMAP;
    }
    assert!(guest.run().triple_faulted);
    assert_eq!(guest.get("CR2"), DATA + u64::from(KERNEL_CS));
}
