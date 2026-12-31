//! Interrupts and exceptions in 32-bit protected mode without paging: what a
//! Multiboot kernel uses once it has loaded its own descriptor tables.
//! Expected values are those of the Intel SDM, Vol. 3A chapter 6.

use fission_emulator::system::boot::{SystemBootConfig, boot_system_bytes};
use fission_emulator::system::{SystemRunStats, UnsupportedGuest};

const LOAD: u32 = 0x10_0000;
const CODE: u32 = LOAD + 0x400;
const GDT: u32 = LOAD + 0x800;
const IDT: u32 = LOAD + 0x1000;
const HANDLERS: u32 = LOAD + 0x2000;
const HANDLER_SIZE: u32 = 0x20;
const VECTORS: u32 = 0x40;
const STACK: u32 = 0x9_0000;

const CODE_32: u16 = 0x08;
const DATA_32: u16 = 0x10;
const ABSENT_CODE: u16 = 0x18;
const CODE_16: u16 = 0x20;
const DATA_AT_64K: u16 = 0x28;
const USER_CODE: u16 = 0x33;
const USER_DATA: u16 = 0x3B;
/// One past the last descriptor.
const NO_DESCRIPTOR: u16 = 0x40;

const DESCRIPTORS: [u64; 8] = [
    0,
    0x00CF_9A00_0000_FFFF, // 0x08: 32-bit code
    0x00CF_9200_0000_FFFF, // 0x10: data
    0x00CF_1A00_0000_FFFF, // 0x18: 32-bit code, not present
    0x008F_9A00_0000_FFFF, // 0x20: 16-bit code
    0x00CF_9201_0000_FFFF, // 0x28: data at 0x10000
    0x00CF_FA00_0000_FFFF, // 0x30: 32-bit code, ring 3
    0x00CF_F200_0000_FFFF, // 0x38: data, ring 3
];

const INTERRUPT_GATE: u8 = 0x8E;
const TRAP_GATE: u8 = 0x8F;

/// `mov dx, 0x604; mov ax, 0x2000; out dx, ax`
const POWER_OFF: &[u8] = &[
    0x66, 0xBA, 0x04, 0x06, 0x66, 0xB8, 0x00, 0x20, 0x66, 0xEF, 0xF4,
];

/// A kernel that loads its own tables and segments and then runs `code` at
/// [`CODE`]. A handler sends its vector and the 16 bytes at `ESP` to COM1 and
/// powers the machine off, unless a test puts another one there.
struct Kernel {
    image: Vec<u8>,
}

impl Kernel {
    fn new(code: &[u8]) -> Self {
        const FLAGS: u32 = 1 << 16;
        const MAGIC: u32 = 0x1BAD_B002;
        let mut kernel = Self {
            image: vec![0; (HANDLERS - LOAD + VECTORS * HANDLER_SIZE) as usize],
        };
        let checksum = 0u32.wrapping_sub(MAGIC).wrapping_sub(FLAGS);
        let header = [MAGIC, FLAGS, checksum, LOAD, LOAD, 0, 0, LOAD + 0x40];
        for (at, word) in (LOAD..).step_by(4).zip(header) {
            kernel.put(at, &word.to_le_bytes());
        }

        let (gdtr, idtr) = (LOAD + 0x20, LOAD + 0x28);
        let limit = |entries: u32| (entries * 8 - 1) as u16;
        kernel.put(gdtr, &limit(DESCRIPTORS.len() as u32).to_le_bytes());
        kernel.put(gdtr + 2, &GDT.to_le_bytes());
        kernel.put(idtr, &limit(VECTORS).to_le_bytes());
        kernel.put(idtr + 2, &IDT.to_le_bytes());
        for (at, descriptor) in (GDT..).step_by(8).zip(DESCRIPTORS) {
            kernel.put(at, &descriptor.to_le_bytes());
        }

        let mut start = vec![0x0F, 0x01, 0x15]; // lgdt [gdtr]
        start.extend(gdtr.to_le_bytes());
        start.extend([0xB8]); // mov eax, DATA_32
        start.extend(u32::from(DATA_32).to_le_bytes());
        start.extend([0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0x8E, 0xE0, 0x8E, 0xE8]); // ds es ss fs gs
        start.extend([0xBC]); // mov esp, STACK
        start.extend(STACK.to_le_bytes());
        start.extend([0x0F, 0x01, 0x1D]); // lidt [idtr]
        start.extend(idtr.to_le_bytes());
        start.push(0xEA); // jmp CODE_32:CODE
        start.extend(CODE.to_le_bytes());
        start.extend(CODE_32.to_le_bytes());
        kernel.put(LOAD + 0x40, &start);
        kernel.put(CODE, code);

        for vector in 0..VECTORS as u8 {
            #[rustfmt::skip]
            let mut report = vec![
                0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
                0xB0, vector,                 // mov al, vector
                0xEE,                         // out dx, al
                0x89, 0xE6,                   // mov esi, esp
                0xB9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16
                0xF3, 0x6E,                   // rep outsb
            ];
            report.extend(POWER_OFF);
            kernel = kernel
                .gate(vector, CODE_32, INTERRUPT_GATE)
                .handler(vector, &report);
        }
        kernel
    }

    fn put(&mut self, at: u32, bytes: &[u8]) {
        let at = (at - LOAD) as usize;
        self.image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn gate(mut self, vector: u8, selector: u16, kind: u8) -> Self {
        let target = u64::from(HANDLERS + u32::from(vector) * HANDLER_SIZE);
        let gate = (target & 0xFFFF)
            | (u64::from(selector) << 16)
            | (u64::from(kind) << 40)
            | ((target & 0xFFFF_0000) << 32);
        self.put(IDT + u32::from(vector) * 8, &gate.to_le_bytes());
        self
    }

    fn handler(mut self, vector: u8, code: &[u8]) -> Self {
        assert!(code.len() <= HANDLER_SIZE as usize);
        self.put(HANDLERS + u32::from(vector) * HANDLER_SIZE, code);
        self
    }

    fn try_run(&self) -> anyhow::Result<SystemRunStats> {
        let config = SystemBootConfig {
            ram_bytes: 8 << 20,
            max_steps: 20_000,
            cpus: 1,
            ..SystemBootConfig::default()
        };
        boot_system_bytes(&self.image, &config).map(|report| report.stats)
    }

    #[track_caller]
    fn run(&self) -> SystemRunStats {
        let stats = self.try_run().unwrap();
        assert!(stats.powered_off, "{stats:?}");
        stats
    }

    /// The vector whose handler ran, and the four words on its stack.
    #[track_caller]
    fn takes(&self) -> (u8, [u32; 4]) {
        let sent = self.run().serial_output;
        assert_eq!(sent.len(), 17, "{sent:02X?}");
        let mut words = [0; 4];
        for (word, bytes) in words.iter_mut().zip(sent[1..].chunks(4)) {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        (sent[0], words)
    }

    #[track_caller]
    fn refused(&self, reason: &str) {
        let error = self.try_run().unwrap_err();
        let refusal = error
            .downcast_ref::<UnsupportedGuest>()
            .unwrap_or_else(|| panic!("{error:#}"));
        assert!(refusal.what.contains(reason), "{refusal}");
    }
}

/// Bit 1 is always set; `XOR reg, reg` sets `ZF` and `PF`.
const AFTER_XOR: u32 = 0x46;
const RF: u32 = 1 << 16;
const CS: u32 = CODE_32 as u32;

#[test]
fn a_handler_returns_to_the_interrupted_code() {
    #[rustfmt::skip]
    let mut code = vec![
        0xF9,                         // stc
        0xCD, 0x30,                   // int 0x30
        0x0F, 0x92, 0xC0,             // setc al
        0x04, 0x30,                   // add al, '0'
        0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
        0xEE,                         // out dx, al
        0x81, 0xFC,                   // cmp esp, STACK
    ];
    code.extend(STACK.to_le_bytes());
    #[rustfmt::skip]
    code.extend([
        0x0F, 0x94, 0xC0,             // sete al
        0x04, 0x30,                   // add al, '0'
        0xEE,                         // out dx, al
    ]);
    code.extend(POWER_OFF);
    #[rustfmt::skip]
    let handler = [
        0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
        0xB0, b'K',                   // mov al, 'K'
        0xEE,                         // out dx, al
        0xF8,                         // clc
        0xCF,                         // iretd
    ];
    let stats = Kernel::new(&code).handler(0x30, &handler).run();
    assert_eq!(stats.serial_output, b"K11");
    assert_eq!(stats.interrupts_delivered, 1);
}

#[test]
fn the_frame_holds_what_the_handler_returns_to() {
    // xor ecx, ecx; then the instruction that raises something at CODE + 2.
    let at = CODE + 2;
    for (instruction, vector, frame) in [
        (&[0xF7, 0xF1][..], 0, [at, CS, AFTER_XOR | RF]), // div ecx
        (&[0x0F, 0x0B], 6, [at, CS, AFTER_XOR | RF]),     // ud2
        (&[0xCC], 3, [at + 1, CS, AFTER_XOR]),            // int3
        (&[0xCD, 0x30], 0x30, [at + 2, CS, AFTER_XOR]),   // int 0x30
    ] {
        let code = [&[0x31, 0xC9], instruction].concat();
        let (taken, words) = Kernel::new(&code).takes();
        assert_eq!((taken, &words[..3]), (vector, &frame[..]), "{code:02X?}");
    }
}

#[test]
fn an_interrupt_gate_masks_interrupts_and_a_trap_gate_does_not() {
    const IF: u32 = 1 << 9;
    // sti; int 0x30, whose handler does: pushfd; int 0x31
    for (kind, masked) in [(INTERRUPT_GATE, true), (TRAP_GATE, false)] {
        let (vector, words) = Kernel::new(&[0xFB, 0xCD, 0x30])
            .gate(0x30, CODE_32, kind)
            .handler(0x30, &[0x9C, 0xCD, 0x31])
            .takes();
        // Its frame, then what PUSHFD pushed.
        assert_eq!(vector, 0x31);
        assert_eq!(words[3] & IF == 0, masked, "{words:X?}");
    }
}

/// The checks of SDM Vol. 2A "INT n", with the selector error codes.
#[test]
fn gates_and_their_segments_are_checked() {
    let int_30 = |selector, kind| Kernel::new(&[0xCD, 0x30]).gate(0x30, selector, kind);
    // The error code of a gate has the IDT bit.
    let gate = |vector: u32| vector << 3 | 2;
    for (kernel, vector, error) in [
        (Kernel::new(&[0xCD, 0x40]), 13, gate(0x40)), // past the limit
        (int_30(CODE_32, 0x0E), 11, gate(0x30)),      // not present
        (int_30(CODE_32, 0x8C), 13, gate(0x30)),      // a call gate
        (int_30(0, INTERRUPT_GATE), 13, 0),
        (int_30(DATA_32, INTERRUPT_GATE), 13, DATA_32.into()),
        (
            int_30(NO_DESCRIPTOR, INTERRUPT_GATE),
            13,
            NO_DESCRIPTOR.into(),
        ),
        (int_30(ABSENT_CODE, INTERRUPT_GATE), 11, ABSENT_CODE.into()),
    ] {
        // The frame is that of INT itself, which did not complete.
        let (taken, words) = kernel.takes();
        assert_eq!((taken, words[0]), (vector, error), "{words:X?}");
        assert_eq!(words[1..], [CODE, CS, 0x2 | RF], "{words:X?}");
    }
}

#[test]
fn segment_loads_are_checked() {
    // mov eax, selector; then the load at CODE + 5.
    for (load, selector, vector, error) in [
        ([0x8E, 0xD0], 0, 13, 0), // mov ss, eax: only 64-bit mode has none
        ([0x8E, 0xD0], CODE_32, 13, CODE_32),
        ([0x8E, 0xD0], USER_DATA, 13, USER_DATA & !3),
        ([0x8E, 0xD8], NO_DESCRIPTOR, 13, NO_DESCRIPTOR), // mov ds, eax
    ] {
        let mut code = vec![0xB8];
        code.extend(u32::from(selector).to_le_bytes());
        code.extend(load);
        let (taken, words) = Kernel::new(&code).takes();
        let expected = [error.into(), CODE + 5, CS, 0x2 | RF];
        assert_eq!((taken, words), (vector, expected), "{code:02X?}");
    }
}

/// A segment ends at 4 GiB, and the address does not wrap within an access.
#[test]
fn an_access_across_4_gib_is_beyond_the_segment() {
    // or eax, -1; then the access at CODE + 3.
    for (access, vector) in [
        (&[0x89, 0x08][..], 13),            // mov [eax], ecx
        (&[0x89, 0xC5, 0x8B, 0x4D, 0], 12), // mov ebp, eax; mov ecx, [ebp]
    ] {
        let code = [&[0x83, 0xC8, 0xFF], access].concat();
        let at = CODE + code.len() as u32 - if vector == 13 { 2 } else { 3 };
        let (taken, words) = Kernel::new(&code).takes();
        assert_eq!((taken, words[0], words[1]), (vector, 0, at), "{code:02X?}");
    }
}

#[test]
fn a_timer_interrupt_wakes_a_halted_kernel() {
    #[rustfmt::skip]
    let mut code = vec![
        // 8259A pair: vectors 0x20 and 0x28, only IRQ0 open.
        0xB0, 0x11, 0xE6, 0x20, 0xE6, 0xA0, // mov al, 0x11; out 0x20, al; out 0xA0, al
        0xB0, 0x20, 0xE6, 0x21,             // mov al, 0x20; out 0x21, al
        0xB0, 0x28, 0xE6, 0xA1,             // mov al, 0x28; out 0xA1, al
        0xB0, 0x04, 0xE6, 0x21,             // mov al, 4; out 0x21, al
        0xB0, 0x02, 0xE6, 0xA1,             // mov al, 2; out 0xA1, al
        0xB0, 0x01, 0xE6, 0x21, 0xE6, 0xA1, // mov al, 1; out 0x21, al; out 0xA1, al
        0xB0, 0xFE, 0xE6, 0x21,             // mov al, 0xFE; out 0x21, al
        // 8254 channel 0: mode 2, a period of 0x100 ticks.
        0xB0, 0x34, 0xE6, 0x43,             // mov al, 0x34; out 0x43, al
        0xB0, 0x00, 0xE6, 0x40,             // mov al, 0; out 0x40, al
        0xB0, 0x01, 0xE6, 0x40,             // mov al, 1; out 0x40, al
        0x31, 0xDB,                         // xor ebx, ebx
        0xFB,                               // sti
        0xF4,                               // hlt
        0x83, 0xFB, 0x03,                   // cmp ebx, 3
        0x75, 0xFA,                         // jne hlt
    ];
    code.extend(POWER_OFF);
    #[rustfmt::skip]
    let handler = [
        0x43,                               // inc ebx
        0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
        0xB0, b'T', 0xEE,                   // mov al, 'T'; out dx, al
        0xB0, 0x20, 0xE6, 0x20,             // mov al, 0x20; out 0x20, al
        0xCF,                               // iretd
    ];
    let stats = Kernel::new(&code).handler(0x20, &handler).run();
    assert_eq!(stats.serial_output, b"TTT");
    assert_eq!(stats.interrupts_delivered, 3);
}

#[test]
fn a_fault_without_a_handler_shuts_the_processor_down() {
    // mov word [idtr], 0; lidt [idtr]; ud2
    let idtr = (LOAD + 0x28).to_le_bytes();
    let mut code = vec![0x66, 0xC7, 0x05];
    code.extend(idtr);
    code.extend([0, 0, 0x0F, 0x01, 0x1D]);
    code.extend(idtr);
    code.extend([0x0F, 0x0B]);
    let stats = Kernel::new(&code).try_run().unwrap();
    assert!(stats.triple_faulted && !stats.powered_off, "{stats:?}");
    assert_eq!(stats.interrupts_delivered, 0);
}

/// What would need another stack, another decoder or segment arithmetic.
#[test]
fn what_the_flat_mode_does_not_model_stops_the_run() {
    let push = |words: &[u32]| -> Vec<u8> {
        let each = |word: &u32| [vec![0x68], word.to_le_bytes().to_vec()].concat();
        words.iter().flat_map(each).collect()
    };
    let iret = |words: &[u32]| [push(words), vec![0xCF]].concat();
    let to_user = iret(&[USER_DATA.into(), STACK, 2, USER_CODE.into(), CODE]);
    Kernel::new(&to_user).refused("outer level");
    let vm = 1 << 17;
    Kernel::new(&iret(&[vm | 2, CS, CODE])).refused("virtual-8086");
    // push 0x4002; popfd; iretd
    Kernel::new(&[push(&[0x4002]), vec![0x9D, 0xCF]].concat()).refused("nested task");
    Kernel::new(&iret(&[2, CODE_16.into(), CODE])).refused("16-bit");

    for (selector, kind, reason) in [
        (CODE_32, 0x85, "task gate"),
        (CODE_32, 0x86, "16-bit"),
        (CODE_16, INTERRUPT_GATE, "16-bit"),
    ] {
        Kernel::new(&[0xCD, 0x30])
            .gate(0x30, selector, kind)
            .refused(reason);
    }
    // mov eax, DATA_AT_64K; mov ds, eax; nop
    let mut code = vec![0xB8];
    code.extend(u32::from(DATA_AT_64K).to_le_bytes());
    code.extend([0x8E, 0xD8, 0x90]);
    Kernel::new(&code).refused("not flat");
}
