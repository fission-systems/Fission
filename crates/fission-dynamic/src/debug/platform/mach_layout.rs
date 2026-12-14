//! Where the Mach thread-state buffers keep what a debugger reads.
//!
//! The layouts are those of `<mach/arm/thread_status.h>` and
//! `<mach/i386/thread_status.h>`: one [`MachLayout`] per instruction set, over
//! the facts of that set's [`DebugIsa`] row. They are data and pure functions
//! of a word buffer, so both are tested here on every host, without a process.

use crate::debug::isa::{self, DebugIsa};
use fission_ttd::RegisterState;

/// 32-bit words in an exception-state buffer, on both machines.
pub(crate) const EXCEPTION_STATE_WORDS: usize = 4;

/// A register's place in the thread state.
#[derive(Debug)]
pub(crate) struct Field {
    name: &'static str,
    /// Byte offset in the buffer.
    offset: usize,
    /// 8, or 4 for a 32-bit field.
    bytes: usize,
}

const fn reg(name: &'static str, offset: usize) -> Field {
    Field {
        name,
        offset,
        bytes: 8,
    }
}

/// The thread, exception and single-step states of one machine.
#[derive(Debug)]
pub(crate) struct MachLayout {
    pub isa: &'static DebugIsa,
    /// The Mach flavor that fills the thread state, and its size in words.
    pub thread_state_flavor: i32,
    pub state_words: usize,
    /// The flavor that reports why a thread last trapped.
    pub exception_state_flavor: i32,
    /// The flavor that carries the single-step switch, and its size in words.
    pub single_step_flavor: i32,
    pub single_step_words: usize,
    /// The word of that buffer the row's single-step bit is in.
    single_step_word: usize,
    /// The exception code is `(words[word] >> shift) & mask`.
    exception_word: usize,
    exception_shift: u32,
    exception_mask: u32,
    /// The program counter's name in `registers`.
    pc_register: &'static str,
    /// In the order a `RegisterState` lists them.
    registers: &'static [Field],
}

/// `x0`..`x28`, then `fp`, `lr`, `sp`, `pc` as 64-bit fields, then `cpsr`.
const AARCH64_REGISTERS: &[Field] = &[
    reg("X0", 0),
    reg("X1", 8),
    reg("X2", 16),
    reg("X3", 24),
    reg("X4", 32),
    reg("X5", 40),
    reg("X6", 48),
    reg("X7", 56),
    reg("X8", 64),
    reg("X9", 72),
    reg("X10", 80),
    reg("X11", 88),
    reg("X12", 96),
    reg("X13", 104),
    reg("X14", 112),
    reg("X15", 120),
    reg("X16", 128),
    reg("X17", 136),
    reg("X18", 144),
    reg("X19", 152),
    reg("X20", 160),
    reg("X21", 168),
    reg("X22", 176),
    reg("X23", 184),
    reg("X24", 192),
    reg("X25", 200),
    reg("X26", 208),
    reg("X27", 216),
    reg("X28", 224),
    reg("X29", 232),
    reg("X30", 240),
    reg("SP", 248),
    reg("PC", 256),
    Field {
        name: "CPSR",
        offset: 264,
        bytes: 4,
    },
];

/// `rax rbx rcx rdx rdi rsi rbp rsp r8..r15 rip rflags cs fs gs`.
const X86_64_REGISTERS: &[Field] = &[
    reg("RAX", 0),
    reg("RBX", 8),
    reg("RCX", 16),
    reg("RDX", 24),
    reg("RDI", 32),
    reg("RSI", 40),
    reg("RBP", 48),
    reg("RSP", 56),
    reg("R8", 64),
    reg("R9", 72),
    reg("R10", 80),
    reg("R11", 88),
    reg("R12", 96),
    reg("R13", 104),
    reg("R14", 112),
    reg("R15", 120),
    reg("RIP", 128),
    reg("RFLAGS", 136),
];

/// `ARM_THREAD_STATE64`, `ARM_EXCEPTION_STATE64` (`far: u64, esr: u32,
/// exception: u32`) and `ARM_DEBUG_STATE64` (`bvr`, `bcr`, `wvr`, `wcr`: 16
/// `u64` each, then `mdscr_el1`).
pub(crate) const AARCH64: MachLayout = MachLayout {
    isa: &isa::AARCH64,
    thread_state_flavor: 6,
    state_words: 68,
    exception_state_flavor: 7,
    single_step_flavor: 15,
    single_step_words: 130,
    single_step_word: 128,
    exception_word: 2,
    exception_shift: 26,
    exception_mask: 0x3f,
    pc_register: "PC",
    registers: AARCH64_REGISTERS,
};

/// `x86_THREAD_STATE64` and `x86_EXCEPTION_STATE64` (`trapno: u16, cpu: u16,
/// err: u32, faultvaddr: u64`). The trap flag is in the thread state itself.
pub(crate) const X86_64: MachLayout = MachLayout {
    isa: &isa::X86_64,
    thread_state_flavor: 4,
    state_words: 42,
    exception_state_flavor: 6,
    single_step_flavor: 4,
    single_step_words: 42,
    single_step_word: 136 / 4,
    exception_word: 0,
    exception_shift: 0,
    exception_mask: 0xffff,
    pc_register: "RIP",
    registers: X86_64_REGISTERS,
};

/// The layout of the machine this build runs on. macOS runs on these two.
pub(crate) const fn host() -> &'static MachLayout {
    if cfg!(target_arch = "x86_64") {
        &X86_64
    } else {
        &AARCH64
    }
}

fn word_at(words: &[u32], byte_offset: usize) -> u64 {
    let index = byte_offset / 4;
    u64::from(words[index]) | (u64::from(words[index + 1]) << 32)
}

fn put_word(words: &mut [u32], byte_offset: usize, value: u64) {
    let index = byte_offset / 4;
    words[index] = value as u32;
    words[index + 1] = (value >> 32) as u32;
}

impl MachLayout {
    fn read(&self, words: &[u32], field: &Field) -> u64 {
        if field.bytes == 4 {
            u64::from(words[field.offset / 4])
        } else {
            word_at(words, field.offset)
        }
    }

    fn pc_offset(&self) -> usize {
        self.registers
            .iter()
            .find(|field| field.name == self.pc_register)
            .expect("every layout names its program counter")
            .offset
    }

    pub(crate) fn to_registers(&self, words: &[u32]) -> RegisterState {
        let mut state = RegisterState::at(self.program_counter(words));
        for field in self.registers {
            state.set(field.name, self.read(words, field));
        }
        state
    }

    /// Write the registers `state` carries into `words`, leaving the rest as
    /// read. The program counter is both a named register and the state's
    /// own; the field a caller changed last is the one it set, so honour
    /// either.
    pub(crate) fn apply_registers(&self, words: &mut [u32], state: &RegisterState) {
        for field in self.registers {
            let value = if field.name == self.pc_register {
                state.get(field.name).unwrap_or(state.pc)
            } else {
                match state.get(field.name) {
                    Some(value) => value,
                    None => continue,
                }
            };
            if field.bytes == 4 {
                words[field.offset / 4] = value as u32;
            } else {
                put_word(words, field.offset, value);
            }
        }
    }

    /// The program counter in a thread-state buffer.
    pub(crate) fn program_counter(&self, words: &[u32]) -> u64 {
        word_at(words, self.pc_offset())
    }

    /// Set the program counter in a thread-state buffer.
    pub(crate) fn set_program_counter(&self, words: &mut [u32], value: u64) {
        put_word(words, self.pc_offset(), value);
    }

    fn exception_code(&self, exception_words: &[u32]) -> u32 {
        (exception_words[self.exception_word] >> self.exception_shift) & self.exception_mask
    }

    /// Whether an exception-state buffer says the thread's last trap was a
    /// breakpoint instruction.
    pub(crate) fn trapped_on_breakpoint(&self, exception_words: &[u32]) -> bool {
        self.exception_code(exception_words) == self.isa.breakpoint_exception
    }

    /// Whether an exception-state buffer says the thread's last trap was a
    /// single step.
    pub(crate) fn trapped_on_single_step(&self, exception_words: &[u32]) -> bool {
        self.exception_code(exception_words) == self.isa.step_exception
    }

    /// Arm or disarm the single step in a buffer of `single_step_flavor`.
    pub(crate) fn set_single_step(&self, words: &mut [u32], on: bool) {
        let bit = self.isa.single_step.mask() as u32;
        if on {
            words[self.single_step_word] |= bit;
        } else {
            words[self.single_step_word] &= !bit;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::architecture::{
        BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
    };
    use fission_sleigh::runtime::try_register_map_for_load_spec;

    const LAYOUTS: [&MachLayout; 2] = [&X86_64, &AARCH64];

    /// A layout's names are what the rest of the debugger asks SLEIGH about,
    /// so each must be a register of its row's language, at its width.
    /// `CPSR` is the exception: the AArch64 specification models the flags as
    /// separate registers and has no word that holds them.
    #[test]
    fn every_register_is_one_the_language_has() {
        for layout in LAYOUTS {
            let spec = BinaryLoadSpec {
                format: String::new(),
                image_base: 0,
                pair: LanguageCompilerSpecPair {
                    language_id: GhidraLanguageId(layout.isa.language_id.to_string()),
                    compiler_spec_id: CompilerSpecId("default".to_string()),
                },
                preferred: true,
                source: String::new(),
            };
            let sizes: std::collections::HashMap<String, u32> =
                try_register_map_for_load_spec(&spec)
                    .expect("register map")
                    .expect("the language has a .sla")
                    .into_iter()
                    .map(|(name, (_, _, size))| (name.to_ascii_uppercase(), size))
                    .collect();
            for field in layout.registers {
                if field.name == "CPSR" {
                    continue;
                }
                assert_eq!(
                    sizes.get(field.name).copied(),
                    Some(field.bytes as u32),
                    "{} of {}",
                    field.name,
                    layout.isa.language_id
                );
            }
        }
    }

    #[test]
    fn registers_survive_a_trip_through_the_word_buffer() {
        for layout in LAYOUTS {
            let mut words = vec![0u32; layout.state_words];
            let mut state = layout.to_registers(&words);
            // A different value in every register; the 32-bit one stays in range.
            for (index, field) in layout.registers.iter().enumerate() {
                let value = if field.bytes == 4 {
                    0x6000_0000 + index as u64
                } else {
                    0x1122_3344_5566_0000 + index as u64
                };
                state.set(field.name, value);
            }
            layout.apply_registers(&mut words, &state);
            let back = layout.to_registers(&words);
            for (name, value) in state.iter() {
                assert_eq!(back.get(name), Some(value), "{name}");
            }
            let pc = state.get(layout.pc_register).expect("pc");
            assert_eq!(layout.program_counter(&words), pc);
            assert_eq!(back.pc, pc);
        }
    }

    /// The offsets are the header's, not whatever reads back what was written.
    #[test]
    fn registers_sit_where_the_mach_headers_put_them() {
        for (layout, name, word) in [
            (&X86_64, "RAX", 0),
            (&X86_64, "RSP", 14),
            (&X86_64, "RIP", 32),
            (&X86_64, "RFLAGS", 34),
            (&AARCH64, "X0", 0),
            (&AARCH64, "X29", 58),
            (&AARCH64, "SP", 62),
            (&AARCH64, "PC", 64),
            (&AARCH64, "CPSR", 66),
        ] {
            let mut words = vec![0u32; layout.state_words];
            words[word] = 0x1234;
            assert_eq!(
                layout.to_registers(&words).get(name),
                Some(0x1234),
                "{name}"
            );
        }
    }

    #[test]
    fn the_program_counter_is_settable_on_its_own() {
        for layout in LAYOUTS {
            let mut words = vec![0u32; layout.state_words];
            layout.set_program_counter(&mut words, 0xdead_beef_cafe);
            assert_eq!(layout.program_counter(&words), 0xdead_beef_cafe);
            assert_eq!(layout.to_registers(&words).pc, 0xdead_beef_cafe);
        }
    }

    #[test]
    fn the_exception_state_names_a_breakpoint_or_step_trap() {
        let mut words = [0u32; EXCEPTION_STATE_WORDS];
        for layout in LAYOUTS {
            assert!(!layout.trapped_on_breakpoint(&words), "an empty state");
        }

        words[2] = 0xf200_0000; // ESR of `BRK #0`
        assert!(AARCH64.trapped_on_breakpoint(&words));
        assert!(!AARCH64.trapped_on_single_step(&words));
        words[2] = 0xca00_0022; // software step, EC 0x32
        assert!(!AARCH64.trapped_on_breakpoint(&words));
        assert!(AARCH64.trapped_on_single_step(&words));
        words[2] = 0x5600_0080; // SVC, EC 0x15
        assert!(!AARCH64.trapped_on_breakpoint(&words));

        words = [3 | (7 << 16), 0, 0, 0]; // #BP on cpu 7
        assert!(X86_64.trapped_on_breakpoint(&words));
        assert!(!X86_64.trapped_on_single_step(&words));
        words[0] = 1; // #DB, a single step
        assert!(!X86_64.trapped_on_breakpoint(&words));
        assert!(X86_64.trapped_on_single_step(&words));
    }

    #[test]
    fn the_single_step_switch_is_one_bit_and_nothing_else_moves() {
        // `EFLAGS.TF` is bit 8 and `mdscr_el1.SS` bit 0.
        for (layout, word, bit) in [(&X86_64, 34, 8), (&AARCH64, 128, 0)] {
            // Every other bit set, the switch's own bit clear on both machines.
            let mut words = vec![0xAAAA_AAAAu32; layout.single_step_words];
            let before = words.clone();
            layout.set_single_step(&mut words, true);
            let changed: Vec<usize> = (0..words.len())
                .filter(|i| words[*i] != before[*i])
                .collect();
            assert_eq!(changed, [word], "exactly one word changes");
            assert_eq!(words[word] ^ before[word], 1 << bit);
            layout.set_single_step(&mut words, false);
            assert_eq!(words, before);
        }
    }
}
