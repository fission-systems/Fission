//! The initial state both sides of a ground-truth check start from.
//!
//! Every byte is defined: a run's registers, arguments and memory are a pure
//! function of `(seed, run, what, where)`. The machine side gets them through
//! the emulator's lazy memory and its register file, the decompiled side
//! through the interpreter's world, and the two agree because each computes
//! the same function -- neither copies from the other, and neither needs to
//! know which values are pointers. A random pointer argument reads the same
//! bytes on both sides wherever it points.
//!
//! The program image is the exception: an address the loaded image maps
//! reads the image, as the machine does.
//!
//! Values are words, not bytes: the first [`EDGE_RUNS`] runs, and one word in
//! eight after them, are edge values (0, 1, -1, the sign bits, small
//! counts). So a pointer chain read from random memory reaches a null, and a
//! count reaches a loop bound, often enough for a function to finish.
//!
//! The first [`UNIFORM_RUNS`] runs are not drawn, or not wholly: each fixes
//! the arguments and registers, the call results and the memory to one word
//! apiece, or leaves a part drawn (all zero, all ones, drawn arguments over
//! zeroed memory with every call returning zero, ...). A divergence that
//! needs every argument to be -1 at once, a pointer argument that leads to
//! zeroed memory, or a call that fails while its argument is a real pointer,
//! is rare in drawn runs and certain in these.

use fission_midend_core::CallingConvention;
use fission_midend_core::ir::NirType;

/// Runs per function unless the caller says otherwise.
pub const DEFAULT_RUNS: usize = 256;

/// The seed every check uses unless told otherwise: a fixed one, so a result
/// can be reproduced from its run number.
pub const DEFAULT_SEED: u64 = 0x6b75_6e61_6669_7373;

/// Runs whose every word is an edge value.
pub const EDGE_RUNS: u32 = 18;

/// How many runs, from which seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunPlan {
    pub runs: usize,
    pub seed: u64,
}

impl Default for RunPlan {
    fn default() -> Self {
        Self {
            runs: DEFAULT_RUNS,
            seed: DEFAULT_SEED,
        }
    }
}

/// What a word is for. Each kind draws from its own stream, so adding a
/// register does not move the arguments.
#[derive(Debug, Clone, Copy)]
enum Stream {
    Memory = 1,
    Argument = 2,
    Register = 3,
    CallResult = 4,
    /// What a stubbed call leaves in a register it may overwrite.
    CallClobber = 5,
    /// What a stubbed call writes to memory it may write.
    CallMemory = 6,
}

const EDGES: [u64; 24] = [
    0,
    1,
    2,
    u64::MAX,
    1 << 63,
    u64::MAX >> 1,
    0x7f,
    0x80,
    0xff,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    7,
    8,
    15,
    16,
    31,
    32,
    63,
    64,
];

/// Which edge value the word `h` picks: reduced in `u64`, so the pick (and
/// every initial state) is the same on a 32-bit host such as wasm32 as on a
/// 64-bit one. `(h >> 8) as usize % len` truncated to the low 32 bits first
/// there, and the same seed and run drew different states.
fn edge_index(h: u64) -> usize {
    ((h >> 8) % EDGES.len() as u64) as usize
}

/// One part of a uniform run: every word the same, or drawn as usual.
#[derive(Debug, Clone, Copy)]
enum Uniform {
    Word(u64),
    Drawn,
}
use Uniform::{Drawn, Word};

/// The first runs, as (arguments and registers; call results; memory).
pub const UNIFORM_RUNS: usize = 10;
const UNIFORM: [(Uniform, Uniform, Uniform); UNIFORM_RUNS] = [
    (Word(0), Word(0), Word(0)),
    (Word(u64::MAX), Word(u64::MAX), Word(u64::MAX)),
    (Word(1), Word(0), Word(0)),
    (Word(u64::MAX), Word(0), Word(0)),
    (Drawn, Word(0), Word(0)),
    (Drawn, Word(1), Word(0)),
    (Drawn, Drawn, Word(0)),
    (Drawn, Word(0), Word(u64::MAX)),
    // The low 32 bits of every slot are zero and the high 32 are not: a
    // 32-bit parameter that is a count or a flag takes its zero path while a
    // wider value passes through the same register unmasked. A drawn word
    // has its low half zero about once in 2^32, so no other run reaches it.
    (Word(0xffff_ffff_0000_0000), Word(0), Word(0)),
    (Word(0x0000_0001_0000_0000), Word(0), Word(0)),
];

/// In a drawn run, one call result in this many is zero: a null pointer, a
/// zero count or success is what callers test a result against most, and an
/// edge draw alone gives it once in 192.
const ZERO_CALL_RESULT_EVERY: u64 = 4;

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// One run's initial state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialState {
    seed: u64,
    run: u32,
}

impl InitialState {
    pub fn new(seed: u64, run: u32) -> Self {
        Self { seed, run }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn run(&self) -> u32 {
        self.run
    }

    fn word(&self, stream: Stream, index: u64) -> u64 {
        if let Some(&(values, calls, memory)) = UNIFORM.get(self.run as usize) {
            let pick = match stream {
                Stream::Memory => memory,
                Stream::CallResult | Stream::CallClobber | Stream::CallMemory => calls,
                Stream::Argument | Stream::Register => values,
            };
            if let Word(w) = pick {
                return w;
            }
        }
        let h = splitmix(
            self.seed
                ^ u64::from(self.run).wrapping_mul(0xd6e8_feb8_6659_fd93)
                ^ ((stream as u64) << 56)
                ^ index.wrapping_mul(0xc2b2_ae3d_27d4_eb4f),
        );
        if matches!(stream, Stream::CallResult) && (h >> 16).is_multiple_of(ZERO_CALL_RESULT_EVERY)
        {
            return 0;
        }
        let edge_run = (UNIFORM_RUNS as u32..EDGE_RUNS).contains(&self.run);
        if edge_run || h.is_multiple_of(8) {
            EDGES[edge_index(h)]
        } else {
            splitmix(h)
        }
    }

    /// The byte at `addr` where nothing -- neither the image nor a write --
    /// says otherwise. Memory is drawn a word at a time, little-endian, so an
    /// aligned pointer-sized read can be an edge value whole.
    pub fn memory_byte(&self, addr: u64) -> u8 {
        (self.word(Stream::Memory, addr / 8) >> ((addr % 8) * 8)) as u8
    }

    /// The `index`th general-purpose register's word.
    pub fn register_word(&self, index: u64) -> u64 {
        self.word(Stream::Register, index)
    }

    /// What the `n`th call (counting from zero) returns.
    pub fn call_result(&self, n: usize) -> u64 {
        self.word(Stream::CallResult, n as u64)
    }

    /// What the `n`th call leaves in the `index`th register it may overwrite.
    pub fn call_clobber(&self, n: usize, index: usize) -> u64 {
        self.word(Stream::CallClobber, ((n as u64) << 8) | index as u64)
    }

    /// The byte the `n`th call writes at `addr`, where it writes at all.
    pub fn call_memory_byte(&self, n: usize, addr: u64) -> u8 {
        let word = self.word(
            Stream::CallMemory,
            (addr / 8).wrapping_mul(0x9e37_79b9) ^ ((n as u64) << 48),
        );
        (word >> ((addr % 8) * 8)) as u8
    }

    /// Shape an explicit raw word by `ty`, `slot_bits`, and the target's
    /// [`Word32Extension`] (matching [`Self::argument_word_for_abi`]).
    pub fn shape_argument_word_for_abi(
        word: u64,
        ty: &NirType,
        slot_bits: u32,
        extension: Word32Extension,
    ) -> u64 {
        let slot_mask = if slot_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << slot_bits) - 1
        };
        let extended = match ty {
            // The bits above the value's own byte are the caller's: nothing
            // here may depend on the tree's type for them, so a tree that
            // wrongly narrows a wider parameter to `bool` still sees them.
            NirType::Bool => (word & !0xffff_ffff) | (word & 1),
            NirType::Int { bits, signed } if *bits < 32 && *bits > 0 => {
                let low = word & ((1u64 << bits) - 1);
                let ext32 = if *signed && low >> (bits - 1) & 1 == 1 {
                    low | (0xffff_ffffu64 & !((1u64 << bits) - 1))
                } else {
                    low
                };
                (word & !0xffff_ffff) | ext32
            }
            _ => word,
        };
        let word = extended & slot_mask;
        if slot_bits < 64 {
            return word;
        }
        let signed = match (extension, ty) {
            (Word32Extension::None, _) => return word,
            (_, NirType::Int { bits, .. }) if *bits == 0 || *bits > 32 => return word,
            (Word32Extension::Sign, NirType::Bool | NirType::Int { .. }) => true,
            (Word32Extension::BySignedness, NirType::Int { signed, .. }) => *signed,
            (Word32Extension::BySignedness, NirType::Bool) => false,
            _ => return word,
        };
        if signed {
            i64::from(word as i32) as u64
        } else {
            u64::from(word as u32)
        }
    }

    /// True if `value` is already in the fixed `EDGES` table.
    pub fn is_edge_value(value: u64) -> bool {
        EDGES.contains(&value)
    }

    /// The register- or stack-slot word that carries argument `index` of
    /// type `ty`, as a caller following the ABI leaves it: a `bool` is 0 or
    /// 1, a type narrower than 32 bits arrives extended to 32 by its own
    /// signedness (what compilers rely on for x86-64 and AArch64 callers),
    /// and the bits above 32 of a 64-bit slot are whatever the caller had.
    pub fn argument_word(&self, index: usize, ty: &NirType, slot_bits: u32) -> u64 {
        let w = self.word(Stream::Argument, index as u64);
        Self::shape_argument_word_for_abi(w, ty, slot_bits, Word32Extension::None)
    }

    /// The same slot word with nothing but the value's own bits shaped by
    /// `ty`: not at all; every bit is the draw. What a caller that
    /// does not extend leaves there (the ABI promises no more), so a
    /// parameter the tree narrows to `u8` while the machine reads all of
    /// it sees bits 8..31 that [`Self::argument_word`] would have cleared.
    ///
    /// A callee compiled by a toolchain that relies on the 32-bit extension
    /// of a narrow argument may legitimately differ on this word, so a run
    /// that uses it cannot call a difference a divergence.
    pub fn argument_word_unextended(&self, index: usize, ty: &NirType, slot_bits: u32) -> u64 {
        let w = self.word(Stream::Argument, index as u64);
        let slot_mask = if slot_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << slot_bits) - 1
        };
        // Nothing of `ty` shapes the word: a byte the tree calls `bool` may
        // be any byte, and whether the callee ignores bits 1..7 (as the
        // x86-64 psABI promises them clear) is exactly what a difference
        // here leaves undecided.
        let _ = ty;
        w & slot_mask
    }

    /// ABI-aware [`Self::argument_word`]: on a 64-bit slot, extends a 32-bit
    /// (or narrower) integer parameter to 64 bits as the target's callers do
    /// ([`Word32Extension`]).
    pub fn argument_word_for_abi(
        &self,
        index: usize,
        ty: &NirType,
        slot_bits: u32,
        extension: Word32Extension,
    ) -> u64 {
        let w = self.word(Stream::Argument, index as u64);
        Self::shape_argument_word_for_abi(w, ty, slot_bits, extension)
    }
}

/// What a caller leaves above a 32-bit integer argument in a 64-bit slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word32Extension {
    /// Nothing is promised (x86-64, AArch64): the bits are the caller's.
    None,
    /// Sign-extended whatever its signedness (LoongArch64 LP64, MIPS64 N64,
    /// RISC-V64 LP64).
    Sign,
    /// Sign- or zero-extended by the value's own signedness (64-bit PowerPC
    /// ELF, both byte orders, and s390x ELF).
    BySignedness,
}

impl Word32Extension {
    /// The rule for a binary of `language_id` whose tree was built for `abi`.
    /// s390x has no [`CallingConvention`] of its own, so the language decides.
    pub fn for_target(abi: CallingConvention, language_id: &str) -> Self {
        if ["s390x:", "PowerPC:BE:64:", "PowerPC:LE:64:"]
            .iter()
            .any(|prefix| language_id.starts_with(prefix))
        {
            return Self::BySignedness;
        }
        match abi {
            CallingConvention::LoongArch64
            | CallingConvention::Mips64
            | CallingConvention::RiscV64 => Self::Sign,
            _ => Self::None,
        }
    }
}

/// Whether `ty` is a parameter type the ABI's 32-bit extension convention
/// shapes ([`InitialState::argument_word`]): a `bool` or an integer under 32
/// bits.
pub fn is_extended_narrow(ty: &NirType) -> bool {
    matches!(ty, NirType::Bool)
        || matches!(ty, NirType::Int { bits, .. } if *bits > 0 && *bits < 32)
}

/// ABI-aware [`is_extended_narrow`]: also includes 32-bit integer parameters on
/// targets whose callers extend them to 64 bits.
pub fn is_extended_narrow_for_abi(ty: &NirType, extension: Word32Extension) -> bool {
    is_extended_narrow(ty)
        || (extension != Word32Extension::None && matches!(ty, NirType::Int { bits: 32, .. }))
}

/// Whether run `run` hands the machine unextended narrow arguments
/// ([`InitialState::argument_word_unextended`]). Run 4 (the first with drawn
/// arguments, so a short plan has one) and every fourth drawn run after the
/// edge runs, so
/// the extended runs keep their full power and a disagreement seen only here
/// is reported as unresolved, not as a divergence.
pub fn runs_unextended(run: u32) -> bool {
    run == 4 || (run >= EDGE_RUNS && run % 4 == 3)
}

/// Whether one policy dimension reflects a genuine machine/ABI constraint or a
/// synthetic assumption made to exercise arbitrary runs in concrete verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintKind {
    RealMachineConstraint,
    SyntheticAssumption,
}

impl ConstraintKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealMachineConstraint => "real_machine_constraint",
            Self::SyntheticAssumption => "synthetic_assumption",
        }
    }
}

/// Every axis of machine/program state modeled when preparing a concrete run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InitialStateDomain {
    Registers,
    MemoryMappingAndPermissions,
    UninitializedBytes,
    ZeroInitializedImage,
    PointerArguments,
    StackAndReturnAddress,
    AbiPreservedRegisters,
    CallStubs,
    NondeterministicEffects,
}

impl InitialStateDomain {
    pub const ALL: [Self; 9] = [
        Self::Registers,
        Self::MemoryMappingAndPermissions,
        Self::UninitializedBytes,
        Self::ZeroInitializedImage,
        Self::PointerArguments,
        Self::StackAndReturnAddress,
        Self::AbiPreservedRegisters,
        Self::CallStubs,
        Self::NondeterministicEffects,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Registers => "registers",
            Self::MemoryMappingAndPermissions => "memory_mapping_and_permissions",
            Self::UninitializedBytes => "uninitialized_bytes",
            Self::ZeroInitializedImage => "zero_initialized_image",
            Self::PointerArguments => "pointer_arguments",
            Self::StackAndReturnAddress => "stack_and_return_address",
            Self::AbiPreservedRegisters => "abi_preserved_registers",
            Self::CallStubs => "call_stubs",
            Self::NondeterministicEffects => "nondeterministic_effects",
        }
    }
}

/// One documented entry in the initial-state policy inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialStatePolicyItem {
    pub domain: InitialStateDomain,
    pub kind: ConstraintKind,
    pub summary: &'static str,
}

/// Explicit inventory of machine constraints vs. synthetic assumptions active
/// for a concrete verification pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialStatePolicy {
    pub lazy_memory_enabled: bool,
    pub arbitrary_gp_registers: bool,
    pub stubbed_calls_enabled: bool,
    pub strict_mapped_permissions: bool,
    pub items: Vec<InitialStatePolicyItem>,
}

impl InitialStatePolicy {
    /// Policy active during broad deterministic `InitialState` concrete runs.
    #[must_use]
    pub fn synthetic_default() -> Self {
        Self {
            lazy_memory_enabled: true,
            arbitrary_gp_registers: true,
            stubbed_calls_enabled: true,
            strict_mapped_permissions: false,
            items: vec![
                InitialStatePolicyItem {
                    domain: InitialStateDomain::Registers,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "All non-PC/SP/LR general-purpose registers are seeded from \
                              deterministic SplitMix64 streams (`InitialState::register_word`); \
                              argument slots follow ABI width extension rules.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::MemoryMappingAndPermissions,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "Loaded image pages follow ELF/PE baseline permissions, while \
                              unmapped pages are lazily materialized RWX via `lazy_memory` except \
                              unmappable boundary addresses (such as the top page).",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::UninitializedBytes,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "Reads from unmapped addresses return deterministic pseudo-random \
                              memory words rather than faulting; private stack reads before write \
                              trigger `UndefinedRead` / `undefined_frame_read` gating.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::ZeroInitializedImage,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "In odd-numbered runs the image's writable zero-initialized bytes \
                              (section tails past their file bytes, at most 256 KiB, in section \
                              order) hold deterministic pseudo-random bytes instead of zeros, as \
                              globals a program has already written do; even runs keep the \
                              zeros. Not seeded: images without section headers, bytes past the \
                              cap, TLS and heap zeros, zero bytes inside file-backed data. A run \
                              that reads or writes seeded bytes is a synthetic-model run.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::PointerArguments,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "Pointer-typed and unknown integer slots may contain arbitrary edge or \
                              random 64-bit words, including null and unmapped pointers.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::StackAndReturnAddress,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Entry SP reserves ABI shadow/home space and stack-argument slots below \
                              baseline SP while keeping ABI alignment and pushing/setting sentinel \
                              return address `0x0`.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::AbiPreservedRegisters,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "ABI callee-saved registers are snapshot before entry and verified \
                              unchanged together with SP restoration on normal return.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::CallStubs,
                    kind: ConstraintKind::SyntheticAssumption,
                    summary: "Direct and tail calls inside decoded flow are replaced by synthetic \
                              deterministic stubs (`CallStub`) supplying return values, caller-saved \
                              clobbers, and bounded memory writes outside private frame/TLS/RO image.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::NondeterministicEffects,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Concurrency, syscalls, host hardware state, and unmodeled I/O are not \
                              modeled as deterministic oracle effects; runs remain trace samples only.",
                },
            ],
        }
    }

    /// Policy active when verifying an explicit mapped initial state without lazy
    /// unmapped memory or synthetic call stubs.
    #[must_use]
    pub fn native_admissible() -> Self {
        Self {
            lazy_memory_enabled: false,
            arbitrary_gp_registers: false,
            stubbed_calls_enabled: false,
            strict_mapped_permissions: true,
            items: vec![
                InitialStatePolicyItem {
                    domain: InitialStateDomain::Registers,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Baseline emulator register setup plus explicit ABI integer argument \
                              words in caller registers/stack slots.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::MemoryMappingAndPermissions,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Strict `PageMap` enforcement (`lazy_memory = None`, `enforce_page_faults \
                              = true`); unmapped or permission-violating accesses fault.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::UninitializedBytes,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Only baseline mapped image, stack, TLS, and explicitly installed scratch \
                              buffers are readable; private frame reads before write are caught as \
                              undefined reads.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::ZeroInitializedImage,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Zero-initialized image memory holds the zeros the loader maps; it is \
                              never seeded in strict native runs.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::PointerArguments,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Caller supplies explicit valid pointer addresses into baseline-mapped \
                              sections or installed scratch buffers (or deliberately invalid pointers \
                              to test fault agreement).",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::StackAndReturnAddress,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Entry SP reserves ABI shadow/home space and stack-argument slots below \
                              baseline SP while keeping ABI alignment and setting sentinel return \
                              address `0x0`.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::AbiPreservedRegisters,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "ABI callee-saved registers and SP balance are verified at function return.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::CallStubs,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "No synthetic call stubs are permitted for `NativeAdmissible` runs; any \
                              stubbed call demotes admissibility out of native admissible.",
                },
                InitialStatePolicyItem {
                    domain: InitialStateDomain::NondeterministicEffects,
                    kind: ConstraintKind::RealMachineConstraint,
                    summary: "Runs observe only single-thread deterministic execution over mapped state \
                              and never claim universal equivalence across unmodeled effects.",
                },
            ],
        }
    }
}

/// Classification of whether a concrete run's observed state could occur in an
/// independent native execution of the loaded binary image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateAdmissibility {
    /// Every read, write, register contract, frame boundary, and termination stayed
    /// strictly inside mapped image/stack/explicit buffers with no stubbed calls or
    /// synthetic lazy-memory reliance.
    NativeAdmissible,
    /// The run agreed or diverged only under synthetic model assumptions (e.g.
    /// `lazy_memory` backing unmapped pointers or `CallStub` interception).
    SyntheticModel,
    /// Admissibility or comparability could not be justified (undefined frame read,
    /// unjustified escaped/overlapping frame exclusion, skipped error, or non-comparable
    /// exit).
    Unknown,
}

impl StateAdmissibility {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeAdmissible => "native_admissible",
            Self::SyntheticModel => "synthetic_model",
            Self::Unknown => "unknown",
        }
    }
}

/// Exact provenance and admissibility classification for one concrete run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialStateIdentity {
    pub seed: Option<u64>,
    pub run: Option<u32>,
    pub pointer_bits: u32,
    pub raw_slots: Vec<u64>,
    pub admissibility: StateAdmissibility,
    pub admissibility_reasons: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The edge pick reads every bit of the word, not the low 32: `h >> 8`
    /// here is 2^40, which is 16 mod 24 and would be 0 truncated to a
    /// 32-bit `usize`. Native, this pins the arithmetic; the wasm32 build
    /// is checked end to end by `fission-wasm/tests/node/smoke.mjs`, whose
    /// run counts must equal the native command's.
    #[test]
    fn the_edge_pick_does_not_depend_on_the_host_word_size() {
        assert_eq!(edge_index(1 << 48), 16);
        assert_eq!(edge_index((1 << 48) | (5 << 8)), (16 + 5) % EDGES.len());
    }

    #[test]
    fn a_run_is_a_pure_function_of_its_seed_and_number() {
        let a = InitialState::new(DEFAULT_SEED, 40);
        let b = InitialState::new(DEFAULT_SEED, 40);
        let c = InitialState::new(DEFAULT_SEED, 41);
        let bytes = |s: InitialState| {
            (0..64u64)
                .map(|i| s.memory_byte(0x1000 + i))
                .collect::<Vec<_>>()
        };
        assert_eq!(bytes(a), bytes(b));
        assert_ne!(bytes(a), bytes(c));
        assert_eq!(a.call_result(3), b.call_result(3));
    }

    #[test]
    fn the_first_runs_give_every_word_one_value() {
        let words = |run: u32| {
            let s = InitialState::new(DEFAULT_SEED, run);
            let values: Vec<u64> = (0..8)
                .map(|i| s.register_word(i))
                .chain((0..8).map(|i| s.argument_word(i as usize, &NirType::Unknown, 64)))
                .collect();
            let calls: Vec<u64> = (0..8).map(|i| s.call_result(i)).collect();
            let memory: Vec<u8> = (0..64).map(|i| s.memory_byte(0x5000 + i * 37)).collect();
            (values, calls, memory)
        };
        let all = |v: &[u64], w: u64| v.iter().all(|&x| x == w);
        let (v, c, m) = words(0);
        assert!(all(&v, 0) && all(&c, 0) && m.iter().all(|&b| b == 0));
        let (v, c, m) = words(1);
        assert!(all(&v, u64::MAX) && all(&c, u64::MAX) && m.iter().all(|&b| b == 0xff));
        let (v, c, m) = words(3);
        assert!(all(&v, u64::MAX) && all(&c, 0) && m.iter().all(|&b| b == 0));
        // Arguments that look like pointers, every call failing, over zeroed
        // memory.
        let (v, c, m) = words(4);
        assert!(v.iter().filter(|&&w| !EDGES.contains(&w)).count() > 12);
        assert!(all(&c, 0) && m.iter().all(|&b| b == 0));
    }

    #[test]
    fn a_drawn_call_result_is_often_zero() {
        let zeros = (100..200)
            .flat_map(|run| {
                let s = InitialState::new(DEFAULT_SEED, run);
                (0..8).map(move |i| s.call_result(i))
            })
            .filter(|&w| w == 0)
            .count();
        assert!((140..270).contains(&zeros), "about one in four: {zeros}");
    }

    #[test]
    fn early_runs_are_edge_values_and_later_ones_mostly_are_not() {
        let edge = InitialState::new(DEFAULT_SEED, UNIFORM_RUNS as u32);
        for i in 0..32 {
            assert!(EDGES.contains(&edge.register_word(i)));
        }
        let late = InitialState::new(DEFAULT_SEED, 100);
        let edges = (0..800)
            .filter(|&i| EDGES.contains(&late.register_word(i)))
            .count();
        assert!((50..200).contains(&edges), "about one in eight: {edges}");
    }

    #[test]
    fn a_uniform_run_leaves_the_low_half_of_a_64_bit_argument_zero_and_the_high_half_not() {
        let hi_run = (0..UNIFORM_RUNS as u32)
            .map(|run| InitialState::new(DEFAULT_SEED, run))
            .find(|s| s.argument_word(0, &NirType::Unknown, 64) == 0xffff_ffff_0000_0000)
            .expect("a uniform run with only the high half set");
        for i in 0..4 {
            let w = hi_run.argument_word(i, &NirType::Unknown, 64);
            assert_eq!((w as u32, w >> 32), (0, 0xffff_ffff), "slot {i}");
            // A 32-bit target reads the low half: zero, as the all-zero run.
            assert_eq!(hi_run.argument_word(i, &NirType::Unknown, 32), 0);
        }
    }

    #[test]
    fn arguments_keep_the_extension_the_abi_promises() {
        for run in 0..64 {
            let s = InitialState::new(DEFAULT_SEED, run);
            for i in 0..4 {
                let b = s.argument_word(i, &NirType::Bool, 64);
                assert!(b as u32 <= 1, "bool is 0 or 1 in the low word: {b:#x}");
                let c = s.argument_word(
                    i,
                    &NirType::Int {
                        bits: 8,
                        signed: true,
                    },
                    64,
                );
                let low32 = c as u32;
                assert_eq!(
                    low32 as i32,
                    (c as u8) as i8 as i32,
                    "char sign-extended to 32: {c:#x}"
                );
                let u = s.argument_word(
                    i,
                    &NirType::Int {
                        bits: 16,
                        signed: false,
                    },
                    64,
                );
                assert_eq!(
                    u as u32,
                    (u as u16) as u32,
                    "ushort zero-extended to 32: {u:#x}"
                );
                let narrow = s.argument_word(
                    i,
                    &NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                    32,
                );
                assert_eq!(narrow >> 32, 0, "a 32-bit slot holds 32 bits");
            }
        }
    }

    #[test]
    fn narrow_arguments_do_not_lose_the_bits_the_tree_type_does_not_have() {
        let bool_seen = (0..256).any(|run| {
            let s = InitialState::new(DEFAULT_SEED, run);
            s.argument_word(0, &NirType::Bool, 64) >> 32 != 0
        });
        assert!(bool_seen, "bits 32.. of a bool slot come from the draw");
        let byte_seen = (0..256).filter(|&r| runs_unextended(r)).any(|run| {
            let s = InitialState::new(DEFAULT_SEED, run);
            s.argument_word_unextended(0, &NirType::Bool, 64) & 0xff > 1
        });
        assert!(byte_seen, "a bool-typed byte reaches 2..255");
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        for run in (0..256).filter(|&r| runs_unextended(r)) {
            let s = InitialState::new(DEFAULT_SEED, run);
            for i in 0..4 {
                let w = s.argument_word_unextended(i, &u8_ty, 64);
                assert_eq!(w, s.argument_word(i, &NirType::Unknown, 64), "run {run}");
                let b = s.argument_word_unextended(i, &NirType::Bool, 64);
                assert_eq!(b, w, "a bool's byte is any byte here");
            }
        }
        assert!(runs_unextended(19));
        assert!(!runs_unextended(EDGE_RUNS));
        assert!(runs_unextended(4), "a short plan still has one");
        assert!(!runs_unextended(3), "uniform and edge runs stay as drawn");
    }

    #[test]
    fn policy_inventories_cover_all_domains_and_distinguish_synthetic_assumptions() {
        let synthetic = InitialStatePolicy::synthetic_default();
        assert!(synthetic.lazy_memory_enabled);
        assert!(synthetic.arbitrary_gp_registers);
        assert!(synthetic.stubbed_calls_enabled);
        assert!(!synthetic.strict_mapped_permissions);
        assert_eq!(synthetic.items.len(), InitialStateDomain::ALL.len());
        for domain in InitialStateDomain::ALL {
            assert!(
                synthetic.items.iter().any(|item| item.domain == domain),
                "synthetic policy missing domain {domain:?}"
            );
        }
        assert!(
            synthetic
                .items
                .iter()
                .any(|item| item.kind == ConstraintKind::SyntheticAssumption)
        );
        assert!(
            synthetic
                .items
                .iter()
                .any(|item| item.kind == ConstraintKind::RealMachineConstraint)
        );

        let native = InitialStatePolicy::native_admissible();
        assert!(!native.lazy_memory_enabled);
        assert!(!native.arbitrary_gp_registers);
        assert!(!native.stubbed_calls_enabled);
        assert!(native.strict_mapped_permissions);
        assert_eq!(native.items.len(), InitialStateDomain::ALL.len());
        assert!(
            native
                .items
                .iter()
                .all(|item| item.kind == ConstraintKind::RealMachineConstraint)
        );
        assert_eq!(
            StateAdmissibility::NativeAdmissible.as_str(),
            "native_admissible"
        );
        assert_eq!(
            StateAdmissibility::SyntheticModel.as_str(),
            "synthetic_model"
        );
        assert_eq!(StateAdmissibility::Unknown.as_str(), "unknown");
    }

    #[test]
    fn lp64_abis_sign_extend_32bit_argument_words_to_64_bits() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        // Find a run whose drawn 32-bit word has bit 31 = 1 while bit 63 = 0 (or vice versa),
        // so raw `argument_word` disagrees with 64-bit sign-extension.
        let sample = (4..64u32)
            .map(|r| InitialState::new(DEFAULT_SEED, r))
            .find(|s| {
                let raw = s.argument_word(0, &i32_ty, 64);
                raw != (i64::from(raw as i32) as u64)
            })
            .expect("drawn sample should find non-sign-extended 64-bit word");
        let raw = sample.argument_word(0, &i32_ty, 64);
        assert_eq!(
            sample.argument_word_for_abi(0, &i32_ty, 64, Word32Extension::None),
            raw
        );
        let sign_extended = i64::from(raw as i32) as u64;
        for (abi, language) in [
            (CallingConvention::LoongArch64, "Loongarch:LE:64:lp64d"),
            (CallingConvention::Mips64, "MIPS:BE:64:default"),
            (CallingConvention::RiscV64, "RISCV:LE:64:default"),
        ] {
            let ext = Word32Extension::for_target(abi, language);
            for ty in [&i32_ty, &u32_ty] {
                assert!(is_extended_narrow_for_abi(ty, ext));
                assert_eq!(sample.argument_word_for_abi(0, ty, 64, ext), sign_extended);
            }
        }
        let x86 = Word32Extension::for_target(CallingConvention::SystemVAmd64, "x86:LE:64:default");
        assert!(!is_extended_narrow_for_abi(&i32_ty, x86));
    }

    #[test]
    fn ppc64_and_s390x_extend_32bit_argument_words_by_signedness() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        // A drawn word with bit 31 set, so the two extensions differ.
        let sample = (4..64u32)
            .map(|r| InitialState::new(DEFAULT_SEED, r))
            .find(|s| s.argument_word(0, &i32_ty, 64) & 0x8000_0000 != 0)
            .expect("drawn sample with bit 31 set");
        let low = sample.argument_word(0, &i32_ty, 64) as u32;
        for (abi, language) in [
            (CallingConvention::PowerPc64, "PowerPC:BE:64:default"),
            (CallingConvention::PowerPc64, "PowerPC:LE:64:default"),
            (CallingConvention::Generic, "s390x:BE:64:default"),
        ] {
            let ext = Word32Extension::for_target(abi, language);
            assert!(is_extended_narrow_for_abi(&u32_ty, ext), "{language}");
            assert_eq!(
                sample.argument_word_for_abi(0, &i32_ty, 64, ext),
                i64::from(low as i32) as u64,
                "{language}"
            );
            assert_eq!(
                sample.argument_word_for_abi(0, &u32_ty, 64, ext),
                u64::from(low),
                "{language}"
            );
        }
    }
}
