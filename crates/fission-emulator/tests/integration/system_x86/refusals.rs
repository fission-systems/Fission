//! What the machine does not model stops the run, and says so.

use super::*;

use fission_emulator::system::x86::{cr0, efer};

#[track_caller]
fn refused(guest: &mut Guest, pc: u64, reason: &str) {
    let error = guest.refusal();
    assert!(error.what.contains(reason), "{error}");
    assert_eq!((error.pc, guest.emu.pc), (pc, pc), "{error}");
}

#[test]
fn legal_requests_that_are_not_modelled_stop_the_run() {
    #[rustfmt::skip]
    let compat_iret: &[u8] = &[
        0x6A, 0x2B,                   // push 0x2B
        0x68, 0x00, 0x18, 0x40, 0x00, // push 0x401800
        0x6A, 0x02,                   // push 2
        0x6A, 0x23,                   // push 0x23
        0x68, 0x00, 0x00, 0x40, 0x00, // push 0x400000
        0x48, 0xCF,                   // iretq
    ];
    for (code, at, reason) in [
        (compat_iret, 16, "compatibility mode"),
        (
            &[
                0x0F, 0x20, 0xC0, 0x48, 0x0F, 0xBA, 0xE8, 0x03, 0x0F, 0x22, 0xC0,
            ][..], /* mov rax, cr0; bts rax, 3; mov cr0, rax */
            8,
            "#NM",
        ),
        (
            &[0x68, 0x02, 0x01, 0x00, 0x00, 0x9D][..], /* push 0x102; popfq */
            5,
            "single-step",
        ),
        (
            &[0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x23, 0xF8][..], /* mov eax, 1; mov dr7, rax */
            5,
            "hardware breakpoints",
        ),
        (
            &[
                0xB9, 0x1B, 0x00, 0x00, 0x00, 0x31, 0xD2, 0xB8, 0x00, 0x01, 0xE0, 0xFE, 0x0F, 0x30,
            ][..], /* mov ecx, 0x1B; xor edx, edx; mov eax, 0xFEE00100; wrmsr */
            12,
            "local APIC",
        ),
        (
            &[
                0xBA, 0x00, 0x03, 0xE0, 0xFE, 0xC7, 0x02, 0x00, 0x44, 0x00, 0x00,
            ][..], /* mov edx, 0xFEE00300; mov dword [rdx], 0x4400 */
            5,
            "NMI",
        ),
        (
            &[
                0xB9, 0x74, 0x01, 0x00, 0x00, 0x31, 0xD2, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x30,
                0x0F, 0x35,
            ][..], /* mov ecx, 0x174; xor edx, edx; mov eax, 0x10; wrmsr; sysexit */
            14,
            "compatibility mode",
        ),
        (
            &[0xB0, 0x0B, 0xE6, 0x70, 0xB0, 0x12, 0xE6, 0x71][..],
            6, /* mov al, 0x0B; out 0x70, al; mov al, 0x12; out 0x71, al */
            "real-time clock",
        ),
        (&[0x0F, 0x00, 0xE1][..] /* verr cx */, 0, "VERR"),
        (&[0x0F, 0x02, 0xC1][..] /* lar eax, ecx */, 0, "LAR"),
        (
            &[0xF2, 0x0F, 0xD6, 0xC1][..], /* movdq2q mm0, xmm1 */
            0,
            "MOVDQ2Q",
        ),
        (&[0xD9, 0xF8][..] /* fprem */, 0, "FPREM"),
        (&[0xD9, 0xF5][..] /* fprem1 */, 0, "FPREM1"),
    ] {
        refused(&mut Guest::new(code), KERNEL + at, reason);
    }
}

#[test]
fn a_request_that_was_refused_stops_every_later_run() {
    let mut guest = Guest::new(
        &[
            0xBA, 0x00, 0x03, 0xE0, 0xFE, 0xC7, 0x02, 0x00, 0x44, 0x00, 0x00, 0xF4,
        ], /* mov edx, 0xFEE00300; mov dword [rdx], 0x4400; hlt */
    );
    refused(&mut guest, KERNEL + 5, "NMI");
    // The program counter is past it, as a caller may put it.
    guest.emu.pc = KERNEL + 11;
    let ran = guest.emu.inst_count;
    refused(&mut guest, KERNEL + 11, "NMI");
    assert_eq!(guest.emu.inst_count, ran);
}

#[test]
fn processor_modes_other_than_64_bit_are_not_decoded_as_64_bit() {
    let mut guest = Guest::new(&[0x90] /* nop */);
    guest.machine().cpu.cs = SegmentDescriptor::parse_entry(DESCRIPTORS[4]).into_cache(COMPAT_CS);
    refused(&mut guest, KERNEL, "compatibility mode");

    let mut guest = Guest::new(&[0x90] /* nop */);
    {
        let mut m = guest.machine();
        m.cpu.cs = SegmentDescriptor::parse_entry(0x00CF_9A00_0000_FFFF).into_cache(8);
        m.cpu.cr0 &= !cr0::PG;
        m.cpu.msrs.efer &= !(efer::LMA | efer::LME);
    }
    refused(&mut guest, KERNEL, "protected mode");

    let mut guest = Guest::new(&[0x90] /* nop */);
    guest.machine().cpu.cr0 &= !cr0::PE;
    refused(&mut guest, KERNEL, "does not decode");
}

#[test]
fn real_mode_stops_where_it_would_need_segments_or_vectors() {
    for (code, reason) in [
        (&[0xCD, 0x10][..], "interrupts"),
        (&[0xEA, 0x00, 0x00, 0x00, 0xF0], "segment"),
        (&[0x1F], "segment"),
        (&[0x0F, 0x01, 0x16, 0x00, 0x7D], "system instruction"),
    ] {
        refused(&mut Guest::boot_sector(code), 0x7C00, reason);
    }
    // mov ds, ax: zero is where every segment is.
    let mut guest = Guest::boot_sector(&[0x31, 0xC0, 0x8E, 0xD8, 0xB0, 0x10, 0x8E, 0xD8]);
    refused(&mut guest, 0x7C06, "segment");
    // Divide by zero: there is no vector to go through.
    let mut guest = Guest::boot_sector(&[0x31, 0xC9, 0xF7, 0xF1]);
    refused(&mut guest, 0x7C02, "outside 64-bit mode");

    // The last byte of a segment can be read, but nothing beyond it.
    let mut guest = Guest::boot_sector(&[0xA0, 0xFF, 0xFF, 0xF4] /* mov al, [0xFFFF]; hlt */);
    guest.run();
    for code in [
        &[0xA1, 0xFF, 0xFF][..], // mov ax, [0xFFFF]
        &[0x67, 0x8A, 0x03],     // mov al, [ebx]
    ] {
        let mut guest = Guest::boot_sector(code);
        guest.set("EBX", 0x1_0000);
        refused(&mut guest, 0x7C00, "outside 64-bit mode");
    }

    let mut guest = Guest::boot_sector(&[0x90]);
    guest.machine().cpu.ds = SegmentCache::real_mode(0x1000);
    refused(&mut guest, 0x7C00, "not at zero");
}

#[test]
fn guest_memory_outside_the_bus_has_no_paging_and_no_interrupts() {
    // Arithmetic and port I/O work.
    let mut guest = Guest::in_page_map(&[
        0xB8, 0x06, 0x00, 0x00, 0x00, 0xB9, 0x07, 0x00, 0x00, 0x00, 0xF7, 0xE1, 0xF4,
    ] /* mov eax, 6; mov ecx, 7; mul ecx; hlt */);
    guest.run();
    assert_eq!(guest.get("RAX"), 42);

    let reason = "SystemBusRamAdapter";
    let mut guest = Guest::in_page_map(&[0x90] /* nop */);
    guest.set("IF", 1);
    guest.raise(0x45);
    refused(&mut guest, KERNEL, reason);
    let mut guest = Guest::in_page_map(&[0x90] /* nop */);
    guest.machine().cpu.cr0 |= cr0::PG;
    refused(&mut guest, KERNEL, reason);
    for code in [
        &[0xCC][..],                   /* int3 */
        &[0x0F, 0x0B][..],             /* ud2 */
        &[0x0F, 0x01, 0x14, 0x24][..], /* lgdt [rsp] */
        &[0x8E, 0xD8][..],             /* mov ds, eax */
        &[0x48, 0xCF][..],             /* iretq */
    ] {
        refused(&mut Guest::in_page_map(code), KERNEL, reason);
    }
}

/// An instruction in flat memory used to take what is behind it along: up to
/// seven more were decoded, and one that does not decode was its error.
#[test]
fn bytes_behind_an_instruction_are_not_decoded_with_it() {
    let mut guest = Guest::in_page_map(
        &[
            0x66, 0xBA, 0x04, 0x06, 0x66, 0xB8, 0x00, 0x20, 0x66, 0xEF, 0x0F, 0x04,
        ], /* mov dx, 0x604; mov ax, 0x2000; out dx, ax; .byte 0x0F, 0x04 */
    );
    assert!(guest.run().powered_off);

    // On the bus the bytes behind it may not even be there.
    let mut guest = Guest::new(&[]);
    let end = KERNEL + 0x10_0000; // of the mapped memory
    guest
        .machine()
        .bus
        .load_phys_bytes(end - 1, &[0x90] /* nop */)
        .unwrap();
    guest.emu.pc = end - 1;
    let frame = guest.takes(PF);
    assert_eq!((frame.error_code, frame.rip), (Some(0x10), end));
}

#[test]
fn an_undecodable_instruction_is_an_error_not_an_exception() {
    // An opcode that no processor has.
    let mut guest = Guest::new(&[0x0F, 0x04]);
    let error = guest.try_run(1).unwrap_err();
    assert!(error.to_string().contains("0x100000"), "{error:#}");
}
