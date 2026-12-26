//! What the extent walk needs to know about each instruction set (ADR 0009).

use fission_loader::LoadedBinary;

/// What gas pads 32-bit x86 with besides `nop`: `mov` and `lea` forms that
/// leave their register as it was. `x86gcc_patterns.xml` lists them as filler;
/// the two with a `cs` prefix are what newer gas emits.
const I386_NOPS: &[&[u8]] = &[
    &[0x89, 0xf6],
    &[0x8d, 0x76, 0x00],
    &[0x8d, 0x74, 0x26, 0x00],
    &[0x2e, 0x8d, 0x74, 0x26, 0x00],
    &[0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbf, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbc, 0x27, 0x00, 0x00, 0x00, 0x00],
    &[0x2e, 0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
];

/// What MSVC pads i386 loops with besides `nop`. A gap between blocks may hold
/// these, but a call's fall-through is not carried past them: `mov edi, edi`
/// also starts a hot-patchable function.
const MSVC_I386_NOPS: &[&[u8]] = &[
    &[0x8b, 0xff],
    &[0x8d, 0x49, 0x00],
    &[0x8d, 0x64, 0x24, 0x00],
    &[0x8d, 0x9b, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00],
];

/// Little-endian ARM's padding where there is no `nop` instruction:
/// `mov r8, r8` in Thumb state, `mov r0, r0` in ARM state.
const ARM_NOPS: &[&[u8]] = &[&[0xc0, 0x46], &[0x00, 0x00, 0xa0, 0xe1]];

/// Which jumps go where their decoded target says. The others' p-code is read:
/// a jump through memory reports the slot it loads from as its target.
#[derive(Clone, Copy)]
pub(super) enum DirectJumps {
    /// None can be told apart without it (`ldr pc, [pc]`).
    Unknown,
    /// Every one with a target: an indirect branch names none (AArch64).
    All,
    /// Those whose first byte is one of these (x86's `jmp rel`, not
    /// `jmp [rip+x]`).
    StartingWith(&'static [u8]),
}

impl DirectJumps {
    pub(super) fn includes(self, first_byte: u8) -> bool {
        match self {
            Self::Unknown => false,
            Self::All => true,
            Self::StartingWith(opcodes) => opcodes.contains(&first_byte),
        }
    }
}

/// What the walk needs to know about an instruction set.
#[derive(Clone, Copy)]
pub(super) struct Isa {
    /// The boundary a function after nop padding starts on.
    pub(super) function_alignment: u64,
    /// That boundary is coarser than an instruction's own, so nop padding that
    /// reaches it after a trap or an indirect tail call says the function
    /// ended. It says nothing where every instruction is on one (AArch64, ARM
    /// state) or every other one may be (Thumb).
    pub(super) boundary_ends_trap: bool,
    /// ARM: IT blocks predicate the instructions after them, and a conditional
    /// jump may load its destination.
    pub(super) predication: bool,
    /// Returns, traps and calls can be conditional (ARM's condition field,
    /// PowerPC's `beqlr`). x86 and AArch64 have no such form, so nothing is
    /// lifted to look for one.
    pub(super) conditional_flow: bool,
    /// PC-relative literal pools follow functions.
    pub(super) literal_pools: bool,
    /// Encodings that pad like a `nop` under another mnemonic.
    pub(super) nops: &'static [&'static [u8]],
    /// More of them that only a gap between blocks is read past.
    pub(super) gap_nops: &'static [&'static [u8]],
    /// Sizes read from walks are published: only for the instruction sets the
    /// walk is measured on.
    pub(super) publishes_sizes: bool,
    pub(super) direct_jumps: DirectJumps,
}

impl Isa {
    pub(super) fn of(binary: &LoadedBinary) -> Self {
        let language = binary
            .load_spec()
            .map_or(binary.arch_spec.as_str(), |spec| {
                spec.pair.language_id.as_str()
            });
        let mut fields = language.split(':');
        let processor = fields.next().unwrap_or_default();
        let (endian, size) = (fields.next(), fields.next());
        let i386 = processor == "x86" && size == Some("32");
        Self {
            function_alignment: if processor == "x86" { 16 } else { 4 },
            boundary_ends_trap: processor == "x86",
            predication: processor == "ARM",
            conditional_flow: !matches!(processor, "x86" | "AARCH64"),
            literal_pools: processor != "x86",
            nops: match (processor, endian) {
                _ if i386 => I386_NOPS,
                ("ARM", Some("LE")) => ARM_NOPS,
                _ => &[],
            },
            gap_nops: if i386 { MSVC_I386_NOPS } else { &[] },
            publishes_sizes: matches!(
                (processor, size),
                ("x86", Some("32" | "64")) | ("AARCH64" | "ARM", _)
            ),
            direct_jumps: match processor {
                "x86" => DirectJumps::StartingWith(&[0xe9, 0xeb]),
                "AARCH64" => DirectJumps::All,
                _ => DirectJumps::Unknown,
            },
        }
    }
}
