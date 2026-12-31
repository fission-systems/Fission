//! Descriptor tables, control registers, CPUID, MSRs, the local APIC and the
//! devices behind them.

use super::*;

use fission_emulator::system::real_mode_arch;

#[test]
fn descriptor_tables_load_from_paged_memory() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x00, 0x01, 0x20, 0x00, // mov ecx, 0x200100
        0x0F, 0x01, 0x11,             // lgdt [rcx]
        0x0F, 0x01, 0x59, 0x10,       // lidt [rcx + 16]
        0xB8, 0x40, 0x00, 0x00, 0x00, // mov eax, 0x40
        0x0F, 0x00, 0xD8,             // ltr ax
        0xB8, 0x18, 0x00, 0x00, 0x00, // mov eax, 0x18
        0x8E, 0xD8,                   // mov ds, eax
        0x0F, 0x01, 0x41, 0x20,       // sgdt [rcx + 32]
        0x0F, 0x01, 0x49, 0x30,       // sidt [rcx + 48]
        0x41, 0x0F, 0x00, 0xC8,       // str r8d
        0xB8, 0x40, 0x00, 0x00, 0x00, // mov eax, 0x40
        0x0F, 0x00, 0xD8,             // ltr ax
    ];
    let mut guest = Guest::new(code);
    // The new GDT is in a page whose frame has another address.
    guest.map_data(0, PRESENT | WRITABLE);
    let mut pseudo = [0u8; 32];
    pseudo[..2].copy_from_slice(&0x4Fu16.to_le_bytes());
    pseudo[2..10].copy_from_slice(&DATA.to_le_bytes());
    pseudo[16..18].copy_from_slice(&0xFFEu16.to_le_bytes());
    pseudo[18..26].copy_from_slice(&IDT.to_le_bytes());
    {
        let mut m = guest.machine();
        for (index, raw) in DESCRIPTORS.into_iter().enumerate() {
            m.bus.write_phys_u64(DATA_FRAMES + index as u64 * 8, raw);
        }
        // A TSS that is available, not busy.
        m.bus
            .write_phys_u64(DATA_FRAMES + 0x40, 0x0000_8900_0000_0067 | (TSS << 16));
        m.bus
            .write_phys_bytes(DATA_FRAMES + 0x100, &pseudo)
            .unwrap();
        // Were a table read by physical address, it would find nothing here.
        m.bus.write_phys_bytes(DATA, &[0; 0x200]).unwrap();
    }
    // The second LTR meets the busy bit the first one set.
    let frame = guest.takes(GP);
    assert_eq!(frame.error_code, Some(0x40));
    assert_eq!(guest.get("R8"), 0x40);
    let mut stored = [0; 32];
    let m = guest.machine();
    m.bus
        .read_phys_bytes(DATA_FRAMES + 0x120, &mut stored)
        .unwrap();
    assert_eq!(stored, pseudo);
    assert_eq!((m.cpu.gdtr.base, m.cpu.gdtr.limit), (DATA, 0x4F));
    assert_eq!((m.cpu.idtr.base, m.cpu.idtr.limit), (IDT, 0xFFE));
    assert_eq!((m.cpu.tr.base, m.cpu.tr.limit), (TSS, 0x67));
}

#[test]
fn loading_a_bad_segment_names_it() {
    for (name, selector, vector, error_code) in [
        ("not present", 0x38, NP, 0x38),
        ("past the limit", 0x50, GP, 0x50),
        ("a system segment", 0x40, GP, 0x40),
    ] {
        let mut guest = Guest::new(&[0x8E, 0xD8] /* mov ds, eax */);
        guest.set("RAX", selector);
        let frame = guest.takes(vector);
        assert_eq!(frame.error_code, Some(error_code), "{name}");
        assert_eq!(guest.machine().cpu.ds.selector, KERNEL_DS, "{name}");
    }
}

#[test]
fn control_registers_read_back_the_machine_state() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x0F, 0x20, 0xC0,       // mov rax, cr0
        0x0F, 0x20, 0xDB,       // mov rbx, cr3
        0x0F, 0x20, 0xE1,       // mov rcx, cr4
        0x0F, 0x01, 0xE2,       // smsw edx
        0x48, 0x83, 0xC9, 0x04, // or rcx, 4
        0x0F, 0x22, 0xE1,       // mov cr4, rcx
        0x41, 0x0F, 0x20, 0xE0, // mov r8, cr4
        0xF4,                   // hlt
    ];
    let mut guest = Guest::new(code);
    let (cr0, cr4) = guest.cr0_and_cr4();
    guest.run();
    assert_eq!((guest.get("RAX"), guest.get("RDX")), (cr0, cr0));
    assert_eq!(guest.get("RBX"), PML4);
    assert_eq!((guest.get("RCX"), guest.get("R8")), (cr4 | 4, cr4 | 4));
    assert_eq!(guest.machine().cpu.cr4, cr4 | 4);

    // CR1 does not exist, and reserved bits are refused.
    let mut guest = Guest::new(&[0x0F, 0x20, 0xC8] /* mov rax, cr1 */);
    guest.takes(UD);
    for (register, value) in [(0, 1 << 40), (3, 1 << 60), (4, 1 << 15), (8, 16)] {
        let mut guest = Guest::new(&[0x0F, 0x22, 0xC0 | (register & 7) << 3]);
        if register == 8 {
            guest = Guest::new(&[0x44, 0x0F, 0x22, 0xC0] /* mov cr8, rax */);
        }
        guest.set("RAX", value);
        assert_eq!(guest.takes(GP).rip, KERNEL, "CR{register}");
    }
}

#[test]
fn cpuid_answers_every_time_and_promises_only_what_works() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x41, 0xBC, 0x2C, 0x01, 0x00, 0x00, // mov r12d, 300
        // again: (+0x6)
        0x31, 0xC0,                         // xor eax, eax
        0x0F, 0xA2,                         // cpuid
        0x41, 0xFF, 0xCC,                   // dec r12d
        0x75, 0xF7,                         // jne again
        0x49, 0x89, 0xD8,                   // mov r8, rbx
        0x49, 0x89, 0xD1,                   // mov r9, rdx
        0x49, 0x89, 0xCA,                   // mov r10, rcx
        0xB8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1
        0x0F, 0xA2,                         // cpuid
        0x49, 0x89, 0xCB,                   // mov r11, rcx
        0x49, 0x89, 0xD5,                   // mov r13, rdx
        0xB8, 0x07, 0x00, 0x00, 0x00,       // mov eax, 7
        0x31, 0xC9,                         // xor ecx, ecx
        0x0F, 0xA2,                         // cpuid
        0x49, 0x89, 0xDE,                   // mov r14, rbx
        0xF4,                               // hlt
    ];
    let mut guest = Guest::new(code);
    guest.set("RCX", u64::MAX);
    guest.run();
    assert_eq!(guest.halted_in(), None);
    let vendor = ["R8", "R9", "R10"].map(|name| (guest.get(name) as u32).to_le_bytes());
    assert_eq!(vendor.concat(), b"GenuineIntel");
    assert_eq!(guest.get("R11"), 0x00A0_2000, "CX16, x2APIC and POPCNT");
    assert_eq!(guest.get("R13") >> 11 & 1, 1, "SYSENTER");
    assert_eq!(guest.get("R14"), 1 << 7 | 1 << 20, "SMEP and SMAP");

    // What it does not promise is undefined, and cannot be switched on.
    for code in [
        &[0x0F, 0xAE, 0x21][..],                   /* xsave [rcx] */
        &[0x0F, 0xAE, 0x29][..],                   /* xrstor [rcx] */
        &[0x0F, 0xAE, 0x31][..],                   /* xsaveopt [rcx] */
        &[0x0F, 0x01, 0xD0][..],                   /* xgetbv */
        &[0x0F, 0x01, 0xD1][..],                   /* xsetbv */
        &[0x0F, 0x01, 0xC8][..],                   /* monitor */
        &[0xF3, 0x48, 0x0F, 0xAE, 0xC0][..],       /* rdfsbase rax */
        &[0x48, 0x0F, 0xC7, 0xF0][..],             /* rdrand rax */
        &[0x0F, 0x01, 0xC1][..],                   /* vmcall */
        &[0xC5, 0xF4, 0x58, 0xC2][..],             /* vaddps ymm0, ymm1, ymm2 */
        &[0x62, 0xF1, 0x75, 0x48, 0xEF, 0xC2][..], /* vpxord zmm0, zmm1, zmm2 */
    ] {
        let mut guest = Guest::new(code);
        guest.set("RCX", KERNEL_STACK);
        assert_eq!(guest.takes(UD).rip, KERNEL, "{code:X?}");
    }
    let mut guest = Guest::new(&[
        0x0F, 0x20, 0xE0, 0x48, 0x0F, 0xBA, 0xE8, 0x12, 0x0F, 0x22, 0xE0,
    ] /* mov rax, cr4; bts rax, 18; mov cr4, rax */);
    guest.takes(GP);
}

#[test]
fn an_unknown_msr_faults() {
    for code in [
        &[0x0F, 0x32][..], /* rdmsr */
        &[0x0F, 0x30][..], /* wrmsr */
    ] {
        for index in [0xDEAD, 0x808] {
            let mut guest = Guest::new(code);
            guest.set("RCX", index);
            guest.set("RAX", 0);
            guest.set("RDX", 0);
            let frame = guest.takes(GP);
            assert_eq!((frame.error_code, frame.rip), (Some(0), KERNEL));
        }
    }
}

#[test]
fn the_time_stamp_counter_moves_forward_from_what_is_written() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x0F, 0x31,                   // rdtsc
        0x41, 0x89, 0xC0,             // mov r8d, eax
        0x0F, 0x31,                   // rdtsc
        0x41, 0x89, 0xC1,             // mov r9d, eax
        0xB9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 0x10
        0xBA, 0x34, 0x12, 0x00, 0x00, // mov edx, 0x1234
        0x31, 0xC0,                   // xor eax, eax
        0x0F, 0x30,                   // wrmsr
        0xB9, 0x03, 0x01, 0x00, 0xC0, // mov ecx, 0xC0000103
        0x31, 0xD2,                   // xor edx, edx
        0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
        0x0F, 0x30,                   // wrmsr
        0x0F, 0x01, 0xF9,             // rdtscp
        0x41, 0x89, 0xD2,             // mov r10d, edx
        0x41, 0x89, 0xCB,             // mov r11d, ecx
        0xB9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 0x10
        0x0F, 0x32,                   // rdmsr
        0x41, 0x89, 0xD4,             // mov r12d, edx
        0x0F, 0x20, 0xE0,             // mov rax, cr4
        0x48, 0x83, 0xC8, 0x04,       // or rax, 4
        0x0F, 0x22, 0xE0,             // mov cr4, rax
        0x0F, 0x31,                   // rdtsc
        0xF4,                         // hlt
    ];
    let mut guest = Guest::new(code);
    guest.run();
    assert!(guest.get("R9") > guest.get("R8"));
    assert_eq!((guest.get("R10"), guest.get("R11")), (0x1234, 7));
    assert_eq!((guest.get("R12"), guest.halted_in()), (0x1234, None));

    // CR4.TSD keeps it from ring 3.
    let mut guest = Guest::new(&[]);
    guest.machine().cpu.cr4 |= 4;
    guest.enter_user(&[0x0F, 0x31] /* rdtsc */);
    guest.takes(GP);
}

#[test]
fn reading_the_time_stamp_counter_does_not_speed_it_up() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0x0F, 0x31,                   // rdtsc
        0x41, 0x89, 0xC0,             // mov r8d, eax
        0x0F, 0x31,                   // rdtsc, 2 instructions later
        0x41, 0x89, 0xC1,             // mov r9d, eax
        0x90, 0x90, 0x90, 0x90,       // nop, 8 times
        0x90, 0x90, 0x90, 0x90,
        0x0F, 0x31,                   // rdtsc, 10 instructions later
        0x41, 0x89, 0xC2,             // mov r10d, eax
        0xF4,                         // hlt
    ];
    let mut guest = Guest::new(code);
    guest.run();
    let [first, second, third] = ["R8", "R9", "R10"].map(|name| guest.get(name));
    assert!(second > first);
    assert_eq!(third - second, 5 * (second - first));
}

#[test]
fn cr8_holds_back_interrupts_of_its_priority() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB8, 0x05, 0x00, 0x00, 0x00, // mov eax, 5
        0x44, 0x0F, 0x22, 0xC0,       // mov cr8, rax
        0xFB,                         // sti
        0x90,                         // nop
        0x90,                         // nop
        0x45, 0x0F, 0x20, 0xC1,       // mov r9, cr8
        0xBA, 0x80, 0x00, 0xE0, 0xFE, // mov edx, 0xFEE00080
        0x44, 0x8B, 0x12,             // mov r10d, [rdx]
        0x31, 0xC0,                   // xor eax, eax
        0x44, 0x0F, 0x22, 0xC0,       // mov cr8, rax
        0x90,                         // nop
        0xF4,                         // hlt
    ];
    let mut guest = Guest::new(code);
    guest.raise(0x52);
    let frame = guest.takes(0x52);
    assert_eq!((guest.get("R9"), guest.get("R10")), (5, 0x50));
    assert_eq!(frame.rip, KERNEL + 30);
}

#[test]
fn x2apic_mode_answers_at_its_msrs() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x1B, 0x00, 0x00, 0x00, // mov ecx, 0x1B
        0x31, 0xD2,                   // xor edx, edx
        0xB8, 0x00, 0x0D, 0xE0, 0xFE, // mov eax, 0xFEE00D00
        0x0F, 0x30,                   // wrmsr
        0xB9, 0x0F, 0x08, 0x00, 0x00, // mov ecx, 0x80F
        0xB8, 0xFF, 0x01, 0x00, 0x00, // mov eax, 0x1FF
        0x0F, 0x30,                   // wrmsr
        0xB9, 0x08, 0x08, 0x00, 0x00, // mov ecx, 0x808
        0xB8, 0x20, 0x00, 0x00, 0x00, // mov eax, 0x20
        0x0F, 0x30,                   // wrmsr
        0x0F, 0x32,                   // rdmsr
        0x41, 0x89, 0xC0,             // mov r8d, eax
        0xB9, 0x30, 0x08, 0x00, 0x00, // mov ecx, 0x830
        0xB8, 0x51, 0x00, 0x04, 0x00, // mov eax, 0x40051
        0x0F, 0x30,                   // wrmsr
        0x0F, 0x32,                   // rdmsr
        0x41, 0x89, 0xC1,             // mov r9d, eax
        0xFB,                         // sti
        0x90,                         // nop
        0xF4,                         // hlt
    ];
    let mut guest = Guest::new(code);
    #[rustfmt::skip]
    let handler: &[u8] = &[
        0xB9, 0x0B, 0x08, 0x00, 0x00, // mov ecx, 0x80B
        0x31, 0xC0,                   // xor eax, eax
        0x31, 0xD2,                   // xor edx, edx
        0x0F, 0x30,                   // wrmsr
        0xB9, 0x30, 0x08, 0x00, 0x00, // mov ecx, 0x830
        0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
        0xB8, 0x52, 0x00, 0x00, 0x00, // mov eax, 0x52
        0x0F, 0x30,                   // wrmsr
        0xB9, 0x3F, 0x08, 0x00, 0x00, // mov ecx, 0x83F
        0x31, 0xD2,                   // xor edx, edx
        0xB8, 0x53, 0x00, 0x00, 0x00, // mov eax, 0x53
        0x0F, 0x30,                   // wrmsr
        0xFB,                         // sti
        0x90,                         // nop
        0xF4,                         // hlt
    ];
    guest.handler(0x51, handler);
    // 0x52 goes to a processor that is not there; 0x53 is a self IPI.
    guest.takes(0x53);
    assert_eq!((guest.get("R8"), guest.get("R9")), (0x20, 0x40051));
}

/// The runner looks at the task priority after every system instruction, which
/// must not make the APIC take the guest's xAPIC destinations for x2APIC ones.
#[test]
fn an_ipi_in_xapic_mode_is_addressed_as_that_mode_has_it() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xBA, 0x00, 0x00, 0xE0, 0xFE,                               // mov edx, 0xFEE00000
        0xC7, 0x82, 0xF0, 0x00, 0x00, 0x00, 0xFF, 0x01, 0x00, 0x00, // mov dword [rdx+0xF0], 0x1FF
        0xC7, 0x82, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // mov dword [rdx+0xD0], 0x02000000
        0xFB,                                                       // sti
        0xC7, 0x82, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // mov dword [rdx+0x310], 0x02000000
        0xC7, 0x82, 0x00, 0x03, 0x00, 0x00, 0x51, 0x08, 0x00, 0x00, // mov dword [rdx+0x300], 0x851
        0xFA,                                                       // cli
        0xF4,                                                       // hlt
    ];
    let mut guest = Guest::new(code);
    assert_eq!(guest.takes(0x51).rip, KERNEL + 46);
}

#[test]
fn fs_and_gs_bases_follow_their_msrs_and_swapgs() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x01, 0x01, 0x00, 0xC0,                  // mov ecx, 0xC0000101
        0xB8, 0x00, 0x00, 0x13, 0x00,                  // mov eax, 0x130000
        0x31, 0xD2,                                    // xor edx, edx
        0x0F, 0x30,                                    // wrmsr
        0x65, 0x4C, 0x8B, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, // mov r8, gs:[0x18]
        0xB9, 0x02, 0x01, 0x00, 0xC0,                  // mov ecx, 0xC0000102
        0xB8, 0x00, 0x00, 0x14, 0x00,                  // mov eax, 0x140000
        0x0F, 0x30,                                    // wrmsr
        0x0F, 0x01, 0xF8,                              // swapgs
        0x65, 0x4C, 0x8B, 0x0C, 0x25, 0x18, 0x00, 0x00, 0x00, // mov r9, gs:[0x18]
        0xB9, 0x00, 0x01, 0x00, 0xC0,                  // mov ecx, 0xC0000100
        0xB8, 0x00, 0x00, 0x15, 0x00,                  // mov eax, 0x150000
        0x0F, 0x30,                                    // wrmsr
        0x64, 0x4C, 0x8B, 0x14, 0x25, 0x20, 0x00, 0x00, 0x00, // mov r10, fs:[0x20]
        0xB9, 0x02, 0x01, 0x00, 0xC0,                  // mov ecx, 0xC0000102
        0x0F, 0x32,                                    // rdmsr
        0x41, 0x89, 0xC3,                              // mov r11d, eax
        0xFA,                                          // cli
        0x90,                                          // nop
        0x90,                                          // nop
        0xF4,                                          // hlt
    ];
    let mut guest = Guest::new(code);
    {
        let mut m = guest.machine();
        m.bus.write_phys_u64(0x13_0018, 0x1111_2222_3333_4444);
        m.bus.write_phys_u64(0x14_0018, 0xAAAA_BBBB_CCCC_DDDD);
        m.bus.write_phys_u64(0x15_0020, 0x5555_6666_7777_8888);
    }
    // Interrupts are off, whatever the stale packed register says.
    guest.raise(0x45);
    guest.set("rflags", 0x202);
    guest.set("IF", 0);
    assert_eq!(guest.run().interrupts_delivered, 0);
    assert_eq!(guest.get("R8"), 0x1111_2222_3333_4444);
    assert_eq!(guest.get("R9"), 0xAAAA_BBBB_CCCC_DDDD);
    assert_eq!(guest.get("R10"), 0x5555_6666_7777_8888);
    assert_eq!(guest.get("R11"), 0x13_0000);
}

#[test]
fn mapped_devices_answer_through_paging() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xB9, 0x30, 0x00, 0xE0, 0xFE,       // mov ecx, 0xFEE00030
        0x44, 0x8B, 0x01,                   // mov r8d, [rcx]
        0xB9, 0x00, 0x80, 0x0B, 0x00,       // mov ecx, 0xB8000
        0x66, 0xC7, 0x01, 0x48, 0x0F,       // mov word ptr [rcx], 0x0F48
        0x66, 0xC7, 0x41, 0x02, 0x49, 0x0F, // mov word ptr [rcx + 2], 0x0F49
        0xB9, 0x00, 0x00, 0x20, 0x00,       // mov ecx, 0x200000
        0xC7, 0x01, 0xBE, 0xBA, 0xFE, 0xCA, // mov dword ptr [rcx], 0xCAFEBABE
        0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
        0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
        0x66, 0xEF,                         // out dx, ax
        0xF4,                               // hlt
    ];
    let mut guest = Guest::new(code);
    guest.map_data(0, PRESENT | WRITABLE);
    assert!(guest.run().powered_off);
    assert_eq!(guest.get("R8") & 0xFF, 0x14, "the local APIC's version");
    assert_eq!(guest.machine().vga_lines()[0], "HI");
    assert_eq!(guest.phys_u64(DATA_FRAMES), 0xCAFE_BABE);
    assert_eq!(guest.phys_u64(DATA), 0);
}

#[test]
fn addresses_at_the_ends_of_the_space_do_not_overflow() {
    // The IDT wraps around to addresses that are not mapped.
    let mut guest = Guest::new(&[0xCC] /* int3 */);
    guest.machine().cpu.idtr.base = u64::MAX - 0x20;
    assert!(guest.run().triple_faulted);

    let mut guest = Guest::new(&[0x48, 0xCF] /* iretq */);
    guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
    guest.set("RSP", u64::MAX - 0x17);
    guest.takes(PF);

    let mut guest = Guest::new(&[0x50] /* push rax */);
    guest.gate(PF, HANDLERS + u64::from(PF) * HANDLER_SIZE, 0, 1);
    guest.set("RSP", 0);
    guest.takes(PF);
    assert_eq!(guest.get("CR2"), 0u64.wrapping_sub(8));

    // Selectors of all ones.
    let mut guest = Guest::new(&[0x0F, 0x05, 0x0F, 0x0B] /* syscall; ud2 */);
    {
        let mut m = guest.machine();
        m.cpu.msrs.star = u64::MAX;
        m.cpu.msrs.lstar = KERNEL + 2;
    }
    guest.takes(UD);
    let mut guest = Guest::new(
        &[0xB9, 0x09, 0x00, 0x10, 0x00, 0x48, 0x0F, 0x07, 0x0F, 0x0B], /* mov ecx, 0x100009; sysretq; ud2 */
    );
    guest.machine().cpu.msrs.star = u64::MAX;
    guest.run();
}

#[test]
fn a_real_mode_boot_sector_prints_and_powers_off() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
        0xB0, b'F', 0xEE,       // out dx, 'F'
        0xB0, b'I', 0xEE,       // out dx, 'I'
        0xB0, b'S', 0xEE,       // out dx, 'S'
        0xB0, b'S', 0xEE,       // out dx, 'S'
        0xB0, b'\n', 0xEE,      // out dx, '\n'
        0xBA, 0x04, 0x06,       // mov dx, 0x604
        0xB8, 0x00, 0x20,       // mov ax, 0x2000
        0xEF,                   // out dx, ax
        0xFA,                   // cli
        0xF4,                   // hlt
    ];
    let mut guest = Guest::boot_sector(code);
    let stats = guest.run();
    assert!(stats.powered_off);
    assert_eq!(stats.serial_output, b"FISS\n");
}

/// Operands behind a 16-bit address: through a register, absolute, on the stack
/// and of a string instruction.
#[test]
fn real_mode_code_uses_memory() {
    #[rustfmt::skip]
    let code: &[u8] = &[
        0xBB, 0x00, 0x80,       // mov bx, 0x8000
        0xC7, 0x07, 0x34, 0x12, // mov word [bx], 0x1234
        0xA1, 0x00, 0x80,       // mov ax, [0x8000]
        0x50,                   // push ax
        0x59,                   // pop cx
        0xE8, 0x08, 0x00,       // call store
        0xBE, 0x00, 0x80,       // mov si, 0x8000
        0xFC,                   // cld
        0xAC,                   // lodsb
        0x88, 0xC2,             // mov dl, al
        0xF4,                   // hlt
        // store: (+0x17)
        0x89, 0x4F, 0x02,       // mov [bx + 2], cx
        0xC3,                   // ret
    ];
    let mut guest = Guest::boot_sector(code);
    guest.set("DX", 0);
    guest.run();
    assert_eq!(guest.emu.pc, 0x7C17);
    assert_eq!(guest.machine().bus.read_phys_u32(0x8000), 0x1234_1234);
    let registers = ["AX", "CX", "DX", "SI", "SP"].map(|name| guest.get(name));
    assert_eq!(registers, [0x1234, 0x1234, 0x34, 0x8001, 0x7000]);
}

#[test]
fn user_mode_does_not_take_16_bit_code() {
    assert_eq!(real_mode_arch().pointer_size, 2);
    assert!(ArchInfo::from_language_id("x86:LE:16:Real Mode", None).is_err());
}

#[test]
fn a_full_system_guest_does_not_run_without_its_runner() {
    let mut guest = Guest::new(&[0xF4] /* hlt */);
    let error = guest.emu.run().unwrap_err();
    assert!(error.to_string().contains("SystemRunner"), "{error:#}");
}
