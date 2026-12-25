//! Parameter-slot naming helpers used by normalize entry-param promotion.
//!
//! Full ABI/cspec machinery remains in `fission-pcode`; this module only needs
//! register-name ↔ param-slot mapping given caller-supplied offsets.

use fission_core::CallingConvention;

/// Register spelling and bit width for one `.cspec`/`.sla`-resolved float or
/// vector parameter slot alias.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FloatParamReg {
    pub name: String,
    pub bits: u32,
}

/// Register names (lower case, as the register namer prints them) that
/// normalize may treat as ABI roles. Empty means "unknown": passes keep the
/// statement rather than guess.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AbiRegisterNames {
    /// Callee-saved set: the convention table and the cspec `<unaffected>`
    /// registers, plus the frame pointer and the return-address register a
    /// prologue saves.
    pub preserved: Vec<String>,
    pub stack_pointer: Vec<String>,
    pub frame_pointer: Vec<String>,
    pub return_values: Vec<String>,
}

impl AbiRegisterNames {
    /// Whether `name` is in the preserved set, compared without case.
    pub fn is_preserved(&self, name: &str) -> bool {
        contains_name(&self.preserved, name)
    }

    /// Whether `name` is the stack pointer or the frame pointer, compared
    /// without case.
    pub fn is_stack_or_frame_pointer(&self, name: &str) -> bool {
        contains_name(&self.stack_pointer, name) || contains_name(&self.frame_pointer, name)
    }
}

/// Whether `list` holds `name`, compared without case.
pub fn contains_name(list: &[String], name: &str) -> bool {
    list.iter().any(|listed| listed.eq_ignore_ascii_case(name))
}

/// A scalar float parameter carrier in an independent-bank ABI.
///
/// `offset` is the REGISTER-space low-address byte of the carrier's byte range
/// `[offset, offset + bits / 8)`; `bits` is the scalar width (`32` for float /
/// single, `64` for double). `bank_index` is the carrier's position in the
/// bank's parameter sequence (its first single-precision slot for a double);
/// it, not `offset`, orders formals, because a big-endian register file lays
/// the bank out at decreasing addresses. Aliases that share bytes (ARM `s0`
/// and `d0`, AArch64 `s0` and `d0`) overlap in byte range but keep their own
/// scalar width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndependentFloatParamCarrier {
    pub offset: u64,
    pub bits: u32,
    pub bank_index: usize,
}

/// Minimal ABI view for param-register naming.
#[derive(Debug, Clone)]
pub struct AbiState {
    pub abi: CallingConvention,
    pub is_64bit: bool,
    pub pointer_size: u32,
    pub stack_frame_size: i64,
    pub cspec_param_offsets: Option<Vec<u64>>,
    /// Float parameter register offsets, parallel to `cspec_param_offsets`
    /// when `float_shares_int_slots` (e.g. Win64/Alpha/MIPS64 `<group>` pairing).
    pub cspec_float_param_offsets: Option<Vec<u64>>,
    /// `.cspec`/`.sla`-resolved register aliases and widths per float/vector slot.
    /// When present, slot matching and bit-width lookup use this table directly
    /// for every architecture instead of the legacy x86-only XMM offset fallback.
    pub cspec_float_param_regs: Option<Vec<Vec<FloatParamReg>>>,
    /// True when float slot i and integer slot i are the same C parameter.
    pub float_shares_int_slots: bool,
    pub cspec_stack_arg_base: Option<i64>,
    pub cspec_extrapop: Option<i64>,
    pub frame_pointer_established: bool,
}

impl AbiState {
    pub fn new(
        abi: CallingConvention,
        is_64bit: bool,
        pointer_size: u32,
        stack_frame_size: i64,
    ) -> Self {
        Self {
            abi,
            is_64bit,
            pointer_size,
            stack_frame_size,
            cspec_param_offsets: None,
            cspec_float_param_offsets: None,
            cspec_float_param_regs: None,
            float_shares_int_slots: false,
            cspec_stack_arg_base: None,
            cspec_extrapop: None,
            frame_pointer_established: false,
        }
    }

    pub fn new_with_cspec(
        abi: CallingConvention,
        is_64bit: bool,
        pointer_size: u32,
        stack_frame_size: i64,
        cspec_param_offsets: Option<Vec<u64>>,
        cspec_stack_arg_base: Option<i64>,
        cspec_extrapop: Option<i64>,
    ) -> Self {
        Self {
            abi,
            is_64bit,
            pointer_size,
            stack_frame_size,
            cspec_param_offsets,
            cspec_float_param_offsets: None,
            cspec_float_param_regs: None,
            float_shares_int_slots: false,
            cspec_stack_arg_base,
            cspec_extrapop,
            frame_pointer_established: false,
        }
    }

    pub fn with_frame_pointer_established(mut self, established: bool) -> Self {
        self.frame_pointer_established = established;
        self
    }

    pub fn default_param_offsets(abi: CallingConvention, _pointer_size: u32) -> &'static [u64] {
        match abi {
            CallingConvention::WindowsX64 => &[0x08, 0x10, 0x80, 0x88],
            CallingConvention::SystemVAmd64 => &[0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
            CallingConvention::X86_32 => &[],
            CallingConvention::AArch64 => &[
                0x4000, 0x4008, 0x4010, 0x4018, 0x4020, 0x4028, 0x4030, 0x4038,
            ],
            CallingConvention::Arm32 => &[0x20, 0x24, 0x28, 0x2c],
            CallingConvention::PowerPc32 => &[0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28],
            CallingConvention::PowerPc64 => &[0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50],
            CallingConvention::LoongArch32 => {
                &[0x110, 0x114, 0x118, 0x11c, 0x120, 0x124, 0x128, 0x12c]
            }
            CallingConvention::LoongArch64 => {
                &[0x120, 0x128, 0x130, 0x138, 0x140, 0x148, 0x150, 0x158]
            }
            CallingConvention::Mips32 => &[0x10, 0x14, 0x18, 0x1c],
            // n64 passes eight, in `$4`-`$11` (`a0`-`a3`, then what SLEIGH
            // names `t0`-`t3`); the registers are eight bytes wide.
            CallingConvention::Mips64 => &[0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58],
            CallingConvention::RiscV32 => &[
                0x2028, 0x202c, 0x2030, 0x2034, 0x2038, 0x203c, 0x2040, 0x2044,
            ],
            CallingConvention::RiscV64 => &[
                0x2050, 0x2058, 0x2060, 0x2068, 0x2070, 0x2078, 0x2080, 0x2088,
            ],
            CallingConvention::Generic => &[],
        }
    }

    pub fn effective_param_offsets(&self) -> &[u64] {
        if let Some(offsets) = self.cspec_param_offsets.as_deref() {
            if !offsets.is_empty() {
                return offsets;
            }
        }
        Self::default_param_offsets(self.abi, self.pointer_size)
    }

    pub fn param_slot_for_name(&self, name: &str) -> Option<usize> {
        let offsets = self.effective_param_offsets();
        if offsets.is_empty() {
            return None;
        }
        for (slot, &off) in offsets.iter().enumerate() {
            for candidate in hw_names_for_offset(self.abi, off, self.pointer_size) {
                if candidate.eq_ignore_ascii_case(name) {
                    return Some(slot);
                }
            }
        }
        None
    }

    pub fn param_hw_name(&self, slot: usize) -> Option<String> {
        let offset = *self.effective_param_offsets().get(slot)?;
        hw_names_for_offset(self.abi, offset, self.pointer_size)
            .first()
            .map(|s| (*s).to_string())
    }

    pub fn param_name(&self, slot: usize) -> String {
        format!("param_{}", slot + 1)
    }

    /// Set the float parameter registers and how they line up with the
    /// integer ones. See `AbiState::float_param_hw_names`.
    pub fn with_float_params(mut self, offsets: Option<Vec<u64>>, shares_int_slots: bool) -> Self {
        self.cspec_float_param_offsets = offsets;
        self.float_shares_int_slots = shares_int_slots;
        self
    }

    /// Supply `.cspec`/`.sla`-resolved register aliases and bit widths per
    /// float/vector parameter slot so slot matching works for every ISA.
    pub fn with_float_param_regs(mut self, regs: Option<Vec<Vec<FloatParamReg>>>) -> Self {
        self.cspec_float_param_regs = regs;
        self
    }

    /// Hardware names of the float/vector register that can carry parameter `slot`.
    ///
    /// Only answers when the prototype pairs the classes slot-for-slot -- the
    /// `<group>` shape (Win64, Alpha, MIPS64, ...), where slot `i` can arrive
    /// in either the float or integer register. Under independent-counter ABIs
    /// (SysV, AArch64, LoongArch, ...), a float register's index is *not* its
    /// C parameter position and there is nothing to answer here.
    pub fn float_param_hw_names(&self, slot: usize) -> Vec<String> {
        if !self.float_shares_int_slots {
            return Vec::new();
        }
        if let Some(regs) = self
            .cspec_float_param_regs
            .as_deref()
            .filter(|r| !r.is_empty())
        {
            return regs
                .get(slot)
                .map(|aliases| aliases.iter().map(|r| r.name.clone()).collect())
                .unwrap_or_default();
        }
        let Some(offset) = self
            .cspec_float_param_offsets
            .as_deref()
            .and_then(|offs| offs.get(slot))
            .copied()
        else {
            return Vec::new();
        };
        float_hw_names_for_offset(self.abi, offset, self.pointer_size)
    }

    /// The float slot, if any, whose register is spelled `name`.
    pub fn float_param_slot_for_name(&self, name: &str) -> Option<usize> {
        if !self.float_shares_int_slots {
            return None;
        }
        if let Some(regs) = self
            .cspec_float_param_regs
            .as_deref()
            .filter(|r| !r.is_empty())
        {
            return regs.iter().position(|aliases| {
                aliases
                    .iter()
                    .any(|candidate| candidate.name.eq_ignore_ascii_case(name))
            });
        }
        let offsets = self.cspec_float_param_offsets.as_deref()?;
        offsets.iter().position(|&off| {
            float_hw_names_for_offset(self.abi, off, self.pointer_size)
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(name))
        })
    }

    /// Bit width of the float/vector parameter register spelled `name`,
    /// resolved from `.cspec`/`.sla` data when present, falling back to the
    /// legacy x86 XMM `_Qa`/`_Da` naming helper otherwise.
    pub fn float_param_bits_for_name(&self, name: &str) -> Option<u32> {
        if let Some(regs) = self
            .cspec_float_param_regs
            .as_deref()
            .filter(|r| !r.is_empty())
        {
            for aliases in regs {
                if let Some(reg) = aliases
                    .iter()
                    .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
                {
                    return Some(reg.bits);
                }
            }
            return None;
        }
        float_param_bits_for_name(name)
    }

    /// Resolve a scalar floating-point register name to its independent-bank
    /// parameter carrier.
    ///
    /// Only independent-bank prototypes (for example SysV AMD64, AAPCS64 and
    /// ARM hard-float) have a separate float carrier sequence. Grouped ABIs
    /// pair each float register with an integer slot and use
    /// [`Self::float_param_hw_names`] instead.
    pub fn independent_float_param_carrier_for_name(
        &self,
        name: &str,
    ) -> Option<IndependentFloatParamCarrier> {
        if self.float_shares_int_slots {
            return None;
        }
        let offsets = self.cspec_float_param_offsets.as_deref()?;
        independent_float_carrier_for_name(self.abi, offsets, self.pointer_size, name)
    }

    /// The slot whose float register an access of `size` bytes at
    /// register-space `offset` reads a value from, on an ABI that pairs the
    /// float and integer registers slot by slot. The access is the whole
    /// register or its low-order part, which holds a narrower value: the first
    /// bytes on a little-endian target, the last on a big-endian one.
    pub fn shared_float_param_slot(
        &self,
        offset: u64,
        size: u32,
        is_big_endian: bool,
    ) -> Option<usize> {
        if !self.float_shares_int_slots || size == 0 {
            return None;
        }
        let offsets = self.cspec_float_param_offsets.as_deref()?;
        let registers = self.cspec_float_param_regs.as_deref()?;
        let integers = self.effective_param_offsets();
        let size = u64::from(size);
        offsets
            .iter()
            .zip(registers)
            .enumerate()
            .find_map(|(slot, (&start, aliases))| {
                // Where a slot's two classes are one register, a read of it
                // does not say which of them it sees.
                if integers.get(slot) == Some(&start) {
                    return None;
                }
                let bytes = u64::from(aliases.first()?.bits / 8);
                let low_part = if is_big_endian {
                    offset.checked_add(size)? == start.checked_add(bytes)?
                } else {
                    offset == start
                };
                (size <= bytes && low_part).then_some(slot)
            })
    }

    /// Positions of the independent float bank that a register named `name`
    /// covers, at any width.
    pub fn independent_float_bank_positions(&self, name: &str) -> Option<std::ops::Range<usize>> {
        if self.float_shares_int_slots {
            return None;
        }
        let len = self.cspec_float_param_offsets.as_deref()?.len();
        self.float_register_positions(name)
            .filter(|positions| positions.start < len)
    }

    /// Whether `name` is a floating-point register, or a view of one, on an
    /// ABI whose float registers have a table here -- an argument register or
    /// not.
    pub fn is_float_register(&self, name: &str) -> bool {
        self.float_register_positions(name).is_some()
    }

    /// Where `name` lies in the float register file, counted in the units of
    /// the argument bank.
    fn float_register_positions(&self, name: &str) -> Option<std::ops::Range<usize>> {
        let lower = name.to_ascii_lowercase();
        let (index, span) = match self.abi {
            CallingConvention::AArch64 => ['s', 'd', 'h', 'b', 'q', 'v']
                .into_iter()
                .find_map(|prefix| Some((parse_register_index(&lower, prefix)?, 1)))?,
            CallingConvention::Arm32 => [('s', 1), ('d', 2), ('q', 4)]
                .into_iter()
                .find_map(|(prefix, span)| Some((parse_register_index(&lower, prefix)?, span)))?,
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                let register = lower.strip_prefix("xmm")?;
                let digits = register.split('_').next().unwrap_or(register);
                (digits.parse().ok()?, 1)
            }
            CallingConvention::Mips64 => (parse_register_index(&lower, 'f')?, 1),
            _ => return None,
        };
        let start = index.checked_mul(span)?;
        Some(start..start.checked_add(span)?)
    }

    /// Bank positions one scalar float parameter of `bits` bits takes.
    pub fn independent_float_bank_span(&self, bits: u32) -> usize {
        match self.abi {
            // The bank is counted in single-precision registers.
            CallingConvention::Arm32 => bits.div_ceil(32).max(1) as usize,
            _ => 1,
        }
    }
}

fn parse_register_index(name: &str, prefix: char) -> Option<usize> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// Resolve a scalar float parameter register in an independent-bank ABI.
///
/// The cspec supplies the bank's offsets; this table only translates the
/// hardware names the register model gives the body variables. Scalar aliases
/// that share the same low-address bytes (for example ARM `s0`/`d0` or
/// AArch64 `s0`/`d0`) resolve to the same carrier offset with their own width.
fn independent_float_carrier_for_name(
    abi: CallingConvention,
    offsets: &[u64],
    pointer_size: u32,
    name: &str,
) -> Option<IndependentFloatParamCarrier> {
    match abi {
        CallingConvention::WindowsX64
        | CallingConvention::SystemVAmd64
        | CallingConvention::X86_32 => {
            let bits = float_param_bits_for_name(name)?;
            offsets
                .iter()
                .enumerate()
                .find_map(|(bank_index, &offset)| {
                    float_hw_names_for_offset(abi, offset, pointer_size)
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(name))
                        .then_some(IndependentFloatParamCarrier {
                            offset,
                            bits,
                            bank_index,
                        })
                })
        }
        CallingConvention::AArch64 => {
            // AArch64's cspec lists q0..qN, one vector register per entry.
            // hN/sN/dN are scalar views of qN's low-address bytes.
            let lower = name.to_ascii_lowercase();
            let (bits, index) = if let Some(index) = parse_register_index(&lower, 's') {
                (32, index)
            } else if let Some(index) = parse_register_index(&lower, 'd') {
                (64, index)
            } else if let Some(index) = parse_register_index(&lower, 'h') {
                (16, index)
            } else {
                return None;
            };
            let offset = *offsets.get(index)?;
            Some(IndependentFloatParamCarrier {
                offset,
                bits,
                bank_index: index,
            })
        }
        CallingConvention::Arm32 => {
            // ARM's cspec lists s0..s15 as 4-byte float pentries. sN is one
            // such slot; double dN is the alias covering the adjacent pair
            // s(2N), s(2N+1). Little-endian register files lay the bank out at
            // increasing addresses and big-endian ones at decreasing
            // addresses, so the pair is adjacent in either direction and the
            // double's low address is the lower of the two slots.
            let lower = name.to_ascii_lowercase();
            if let Some(index) = parse_register_index(&lower, 's') {
                let offset = *offsets.get(index)?;
                Some(IndependentFloatParamCarrier {
                    offset,
                    bits: 32,
                    bank_index: index,
                })
            } else if let Some(index) = parse_register_index(&lower, 'd') {
                let slot = index.checked_mul(2)?;
                let first = *offsets.get(slot)?;
                let second = *offsets.get(slot.checked_add(1)?)?;
                let offset = if second == first.checked_add(4)? {
                    first
                } else if first == second.checked_add(4)? {
                    second
                } else {
                    return None;
                };
                Some(IndependentFloatParamCarrier {
                    offset,
                    bits: 64,
                    bank_index: slot,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// x86 `REGISTER`-space names for the low lane of an XMM register.
///
/// `ia.sinc` lays XMM out at `offset=0x1200` in rows of 16 bytes, so lane `a`
/// of `XMMn` sits at `0x1200 + 0x40 * n` under every size decomposition.
/// `.cspec` names the 8-byte spelling (`XMMn_Qa`) and declares `minsize="4"`,
/// so a `float` argument arrives at the same offset under the 4-byte spelling
/// (`XMMn_Da`) instead. Both are returned: they are aliases of one location,
/// and which one a body mentions is just the width of the argument it carries.
/// Only lane `a` is a parameter slot -- the high lanes never carry a scalar.
fn float_hw_names_for_offset(
    abi: CallingConvention,
    offset: u64,
    _pointer_size: u32,
) -> Vec<String> {
    let is_x86 = matches!(
        abi,
        CallingConvention::X86_32 | CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
    );
    if !is_x86 {
        return Vec::new();
    }
    const XMM_QA_BASE: u64 = 0x1200;
    const XMM_STRIDE: u64 = 0x40;
    if offset < XMM_QA_BASE {
        return Vec::new();
    }
    let delta = offset - XMM_QA_BASE;
    if delta % XMM_STRIDE != 0 {
        return Vec::new();
    }
    let index = delta / XMM_STRIDE;
    if index > 15 {
        return Vec::new();
    }
    vec![
        format!("XMM{index}_Qa"),
        format!("xmm{index}_qa"),
        format!("XMM{index}_Da"),
        format!("xmm{index}_da"),
    ]
}

/// Width in bits of the float a parameter register spelled `name` carries:
/// 64 for the `_Qa` (double) spelling, 32 for `_Da` (float). `None` when the
/// name is not an XMM parameter lane.
pub fn float_param_bits_for_name(name: &str) -> Option<u32> {
    let lowered = name.to_ascii_lowercase();
    if !lowered.starts_with("xmm") {
        return None;
    }
    match lowered.rsplit_once('_') {
        Some((_, "qa")) => Some(64),
        Some((_, "da")) => Some(32),
        _ => None,
    }
}

fn hw_names_for_offset(
    abi: CallingConvention,
    offset: u64,
    _pointer_size: u32,
) -> &'static [&'static str] {
    const X64: &[(u64, &[&str])] = &[
        (0x00, &["RAX", "EAX", "AX", "AL", "rax", "eax"]),
        (0x08, &["RCX", "ECX", "CX", "CL", "rcx", "ecx"]),
        (0x10, &["RDX", "EDX", "DX", "DL", "rdx", "edx"]),
        (0x18, &["RBX", "EBX", "BX", "BL", "rbx", "ebx"]),
        (0x20, &["RSP", "ESP", "SP", "SPL", "rsp", "esp"]),
        (0x28, &["RBP", "EBP", "BP", "BPL", "rbp", "ebp"]),
        (0x30, &["RSI", "ESI", "SI", "SIL", "rsi", "esi"]),
        (0x38, &["RDI", "EDI", "DI", "DIL", "rdi", "edi"]),
        (0x80, &["R8", "R8D", "R8W", "R8B", "r8", "r8d"]),
        (0x88, &["R9", "R9D", "R9W", "R9B", "r9", "r9d"]),
    ];
    const X86: &[(u64, &[&str])] = &[
        (0x00, &["EAX", "AX", "AL", "eax"]),
        (0x04, &["ECX", "CX", "CL", "ecx"]),
        (0x08, &["EDX", "DX", "DL", "edx"]),
        (0x0c, &["EBX", "BX", "BL", "ebx"]),
        (0x10, &["ESP", "SP", "esp"]),
        (0x14, &["EBP", "BP", "ebp"]),
        (0x18, &["ESI", "SI", "esi"]),
        (0x1c, &["EDI", "DI", "edi"]),
    ];
    // Ghidra ARM:LE:32:v7 REGISTER space
    const ARM32: &[(u64, &[&str])] = &[
        (0x20, &["r0", "R0"]),
        (0x24, &["r1", "R1"]),
        (0x28, &["r2", "R2"]),
        (0x2c, &["r3", "R3"]),
        (0x30, &["r4", "R4"]),
        (0x34, &["r5", "R5"]),
        (0x38, &["r6", "R6"]),
        (0x3c, &["r7", "R7"]),
        (0x40, &["r8", "R8"]),
        (0x44, &["r9", "R9"]),
        (0x48, &["r10", "R10"]),
        (0x4c, &["r11", "R11", "fp"]),
        (0x50, &["r12", "R12", "ip"]),
        (0x54, &["sp", "SP", "r13"]),
        (0x58, &["lr", "LR", "r14"]),
        (0x5c, &["pc", "PC", "r15"]),
    ];
    const AARCH64: &[(u64, &[&str])] = &[
        (0x4000, &["x0", "w0", "X0", "W0"]),
        (0x4008, &["x1", "w1", "X1", "W1"]),
        (0x4010, &["x2", "w2", "X2", "W2"]),
        (0x4018, &["x3", "w3", "X3", "W3"]),
        (0x4020, &["x4", "w4", "X4", "W4"]),
        (0x4028, &["x5", "w5", "X5", "W5"]),
        (0x4030, &["x6", "w6", "X6", "W6"]),
        (0x4038, &["x7", "w7", "X7", "W7"]),
        (0x00, &["x0", "w0", "X0", "W0"]),
        (0x08, &["x1", "w1", "X1", "W1"]),
        (0x10, &["x2", "w2", "X2", "W2"]),
        (0x18, &["x3", "w3", "X3", "W3"]),
        (0x20, &["x4", "w4", "X4", "W4"]),
        (0x28, &["x5", "w5", "X5", "W5"]),
        (0x30, &["x6", "w6", "X6", "W6"]),
        (0x38, &["x7", "w7", "X7", "W7"]),
    ];
    const PPC32: &[(u64, &[&str])] = &[
        (0x0c, &["r3", "R3"]),
        (0x10, &["r4", "R4"]),
        (0x14, &["r5", "R5"]),
        (0x18, &["r6", "R6"]),
        (0x1c, &["r7", "R7"]),
        (0x20, &["r8", "R8"]),
        (0x24, &["r9", "R9"]),
        (0x28, &["r10", "R10"]),
    ];
    const PPC64: &[(u64, &[&str])] = &[
        (0x18, &["r3", "R3"]),
        (0x20, &["r4", "R4"]),
        (0x28, &["r5", "R5"]),
        (0x30, &["r6", "R6"]),
        (0x38, &["r7", "R7"]),
        (0x40, &["r8", "R8"]),
        (0x48, &["r9", "R9"]),
        (0x50, &["r10", "R10"]),
    ];
    const LOONG32: &[(u64, &[&str])] = &[
        (0x110, &["a0", "A0"]),
        (0x114, &["a1", "A1"]),
        (0x118, &["a2", "A2"]),
        (0x11c, &["a3", "A3"]),
        (0x120, &["a4", "A4"]),
        (0x124, &["a5", "A5"]),
        (0x128, &["a6", "A6"]),
        (0x12c, &["a7", "A7"]),
    ];
    const LOONG64: &[(u64, &[&str])] = &[
        (0x120, &["a0", "A0"]),
        (0x128, &["a1", "A1"]),
        (0x130, &["a2", "A2"]),
        (0x138, &["a3", "A3"]),
        (0x140, &["a4", "A4"]),
        (0x148, &["a5", "A5"]),
        (0x150, &["a6", "A6"]),
        (0x158, &["a7", "A7"]),
    ];
    const MIPS32: &[(u64, &[&str])] = &[
        (0x10, &["a0", "A0"]),
        (0x14, &["a1", "A1"]),
        (0x18, &["a2", "A2"]),
        (0x1c, &["a3", "A3"]),
    ];
    const MIPS64: &[(u64, &[&str])] = &[
        (0x20, &["a0", "A0"]),
        (0x28, &["a1", "A1"]),
        (0x30, &["a2", "A2"]),
        (0x38, &["a3", "A3"]),
        (0x40, &["t0", "T0", "a4", "A4"]),
        (0x48, &["t1", "T1", "a5", "A5"]),
        (0x50, &["t2", "T2", "a6", "A6"]),
        (0x58, &["t3", "T3", "a7", "A7"]),
    ];
    const RISCV32: &[(u64, &[&str])] = &[
        (0x2028, &["a0", "A0"]),
        (0x202c, &["a1", "A1"]),
        (0x2030, &["a2", "A2"]),
        (0x2034, &["a3", "A3"]),
        (0x2038, &["a4", "A4"]),
        (0x203c, &["a5", "A5"]),
        (0x2040, &["a6", "A6"]),
        (0x2044, &["a7", "A7"]),
    ];
    const RISCV64: &[(u64, &[&str])] = &[
        (0x2050, &["a0", "A0"]),
        (0x2058, &["a1", "A1"]),
        (0x2060, &["a2", "A2"]),
        (0x2068, &["a3", "A3"]),
        (0x2070, &["a4", "A4"]),
        (0x2078, &["a5", "A5"]),
        (0x2080, &["a6", "A6"]),
        (0x2088, &["a7", "A7"]),
    ];
    let table = match abi {
        CallingConvention::X86_32 => X86,
        CallingConvention::Arm32 => ARM32,
        CallingConvention::AArch64 => AARCH64,
        CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => X64,
        CallingConvention::PowerPc32 => PPC32,
        CallingConvention::PowerPc64 => PPC64,
        CallingConvention::LoongArch32 => LOONG32,
        CallingConvention::LoongArch64 => LOONG64,
        CallingConvention::Mips32 => MIPS32,
        CallingConvention::Mips64 => MIPS64,
        CallingConvention::RiscV32 => RISCV32,
        CallingConvention::RiscV64 => RISCV64,
        CallingConvention::Generic => &[],
    };
    for &(off, names) in table {
        if off == offset {
            return names;
        }
    }
    &[]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_state_new_resolves_fallback_parameter_slots() {
        let win64 = AbiState::new(CallingConvention::WindowsX64, true, 8, 0);
        assert_eq!(win64.param_slot_for_name("rcx"), Some(0));
        assert_eq!(win64.param_slot_for_name("rdx"), Some(1));
        assert_eq!(win64.param_slot_for_name("r8"), Some(2));
        assert_eq!(win64.param_slot_for_name("r9"), Some(3));
        assert_eq!(win64.param_slot_for_name("rax"), None);

        let sysv = AbiState::new(CallingConvention::SystemVAmd64, true, 8, 0);
        assert_eq!(sysv.param_slot_for_name("rdi"), Some(0));
        assert_eq!(sysv.param_slot_for_name("rsi"), Some(1));
        assert_eq!(sysv.param_slot_for_name("rdx"), Some(2));
        assert_eq!(sysv.param_slot_for_name("rcx"), Some(3));
        assert_eq!(sysv.param_slot_for_name("r8"), Some(4));
        assert_eq!(sysv.param_slot_for_name("r9"), Some(5));

        let aarch64 = AbiState::new(CallingConvention::AArch64, true, 8, 0);
        assert_eq!(aarch64.param_slot_for_name("x0"), Some(0));
        assert_eq!(aarch64.param_slot_for_name("w0"), Some(0));
        assert_eq!(aarch64.param_slot_for_name("x7"), Some(7));
        assert_eq!(aarch64.param_slot_for_name("w7"), Some(7));
        assert_eq!(aarch64.param_slot_for_name("x8"), None);

        let ppc64 = AbiState::new(CallingConvention::PowerPc64, true, 8, 0);
        assert_eq!(ppc64.param_slot_for_name("r3"), Some(0));
        assert_eq!(ppc64.param_slot_for_name("r10"), Some(7));
        assert_eq!(ppc64.param_slot_for_name("r11"), None);

        let mips32 = AbiState::new(CallingConvention::Mips32, false, 4, 0);
        assert_eq!(mips32.param_slot_for_name("a0"), Some(0));
        assert_eq!(mips32.param_slot_for_name("a3"), Some(3));
        assert_eq!(mips32.param_slot_for_name("a4"), None);

        let loong64 = AbiState::new(CallingConvention::LoongArch64, true, 8, 0);
        assert_eq!(loong64.param_slot_for_name("a0"), Some(0));
        assert_eq!(loong64.param_slot_for_name("a7"), Some(7));

        let riscv32 = AbiState::new(CallingConvention::RiscV32, false, 4, 0);
        assert_eq!(riscv32.param_slot_for_name("a0"), Some(0));
        assert_eq!(riscv32.param_slot_for_name("a7"), Some(7));
        assert_eq!(riscv32.param_slot_for_name("a8"), None);

        let riscv64 = AbiState::new(CallingConvention::RiscV64, true, 8, 0);
        assert_eq!(riscv64.param_slot_for_name("a0"), Some(0));
        assert_eq!(riscv64.param_slot_for_name("a7"), Some(7));
        assert_eq!(riscv64.param_slot_for_name("a8"), None);
    }

    #[test]
    fn float_hw_names_rejects_non_x86_64bit_abis() {
        assert!(float_hw_names_for_offset(CallingConvention::AArch64, 0x1200, 8).is_empty());
        assert!(float_hw_names_for_offset(CallingConvention::PowerPc64, 0x1200, 8).is_empty());
        assert!(float_hw_names_for_offset(CallingConvention::LoongArch64, 0x1200, 8).is_empty());
        assert!(!float_hw_names_for_offset(CallingConvention::WindowsX64, 0x1200, 8).is_empty());
        assert!(!float_hw_names_for_offset(CallingConvention::SystemVAmd64, 0x1200, 8).is_empty());
    }

    /// MIPS64 registers are eight bytes wide, so `$a0` (`$4`) is at byte 0x20
    /// of the register space and the eight n64 argument registers follow.
    #[test]
    fn mips64_argument_registers_are_the_eight_byte_registers_four_to_eleven() {
        let abi = AbiState::new(CallingConvention::Mips64, true, 8, 0);
        let offsets: Vec<u64> = (4..12).map(|register| 8 * register).collect();
        assert_eq!(abi.effective_param_offsets(), offsets);

        // What a cspec resolves for `a0`, `a1`, `a2` and `a3`.
        let resolved = AbiState::new_with_cspec(
            CallingConvention::Mips64,
            true,
            8,
            0,
            Some(offsets[..4].to_vec()),
            None,
            None,
        );
        for abi in [abi, resolved] {
            for (slot, name) in ["a0", "a1", "a2", "a3"].into_iter().enumerate() {
                assert_eq!(abi.param_hw_name(slot).as_deref(), Some(name));
                assert_eq!(abi.param_slot_for_name(name), Some(slot), "{name}");
            }
            // `$2` is the result register, not an argument.
            assert_eq!(abi.param_slot_for_name("v0"), None);
        }
    }

    #[test]
    fn cspec_float_param_regs_work_for_non_x86_abis() {
        let mips64 = AbiState::new(CallingConvention::Mips64, true, 8, 0)
            .with_float_params(Some(vec![0x1060, 0x1068]), true)
            .with_float_param_regs(Some(vec![
                vec![
                    FloatParamReg {
                        name: "f12".to_string(),
                        bits: 64,
                    },
                    FloatParamReg {
                        name: "f12_s".to_string(),
                        bits: 32,
                    },
                ],
                vec![FloatParamReg {
                    name: "f14".to_string(),
                    bits: 64,
                }],
            ]));
        assert_eq!(mips64.float_param_slot_for_name("F12"), Some(0));
        assert_eq!(mips64.float_param_slot_for_name("f12_s"), Some(0));
        assert_eq!(mips64.float_param_slot_for_name("f14"), Some(1));
        assert_eq!(mips64.float_param_slot_for_name("f16"), None);
        assert_eq!(mips64.float_param_bits_for_name("f12"), Some(64));
        assert_eq!(mips64.float_param_bits_for_name("f12_s"), Some(32));
        assert_eq!(mips64.float_param_hw_names(0), vec!["f12", "f12_s"]);

        // Independent-counter ABIs (no <group>) still refuse positional lookup,
        // while bit-width lookup works from cspec metadata.
        let aarch64 = AbiState::new(CallingConvention::AArch64, true, 8, 0)
            .with_float_params(Some(vec![0x4400]), false)
            .with_float_param_regs(Some(vec![vec![
                FloatParamReg {
                    name: "q0".to_string(),
                    bits: 128,
                },
                FloatParamReg {
                    name: "d0".to_string(),
                    bits: 64,
                },
                FloatParamReg {
                    name: "s0".to_string(),
                    bits: 32,
                },
            ]]));
        assert_eq!(aarch64.float_param_slot_for_name("d0"), None);
        assert!(aarch64.float_param_hw_names(0).is_empty());
        assert_eq!(aarch64.float_param_bits_for_name("s0"), Some(32));
        assert_eq!(aarch64.float_param_bits_for_name("d0"), Some(64));
        assert_eq!(aarch64.float_param_bits_for_name("q0"), Some(128));
    }

    #[test]
    fn big_endian_arm_carriers_use_bank_position_for_order_and_low_address_for_range() {
        // Big-endian ARM lays s0..s15 out at decreasing addresses, so s(N+1)
        // sits 4 bytes below sN and dN covers the pair [s(2N+1), s(2N)].
        let offsets: Vec<u64> = (0..16).map(|i| 0x37c - 4 * i).collect();
        let arm = AbiState::new(CallingConvention::Arm32, false, 4, 0)
            .with_float_params(Some(offsets), false);
        assert_eq!(
            arm.independent_float_param_carrier_for_name("s0"),
            Some(IndependentFloatParamCarrier {
                offset: 0x37c,
                bits: 32,
                bank_index: 0
            })
        );
        assert_eq!(
            arm.independent_float_param_carrier_for_name("d0"),
            Some(IndependentFloatParamCarrier {
                offset: 0x378,
                bits: 64,
                bank_index: 0
            })
        );
        assert_eq!(
            arm.independent_float_param_carrier_for_name("d1"),
            Some(IndependentFloatParamCarrier {
                offset: 0x370,
                bits: 64,
                bank_index: 2
            })
        );
        assert!(arm.independent_float_param_carrier_for_name("d8").is_none());
    }

    #[test]
    fn independent_float_carriers_resolve_scalar_aliases_per_bank() {
        let sysv = AbiState::new(CallingConvention::SystemVAmd64, true, 8, 0)
            .with_float_params(Some(vec![0x1200, 0x1240]), false);
        assert_eq!(
            sysv.independent_float_param_carrier_for_name("xmm1_qa"),
            Some(IndependentFloatParamCarrier {
                offset: 0x1240,
                bits: 64,
                bank_index: 1
            })
        );
        assert_eq!(
            sysv.independent_float_param_carrier_for_name("XMM0_DA"),
            Some(IndependentFloatParamCarrier {
                offset: 0x1200,
                bits: 32,
                bank_index: 0
            })
        );
        assert!(
            sysv.independent_float_param_carrier_for_name("rdi")
                .is_none()
        );

        let aarch64 = AbiState::new(CallingConvention::AArch64, true, 8, 0)
            .with_float_params(Some(vec![0x5000, 0x5020]), false);
        assert_eq!(
            aarch64.independent_float_param_carrier_for_name("s1"),
            Some(IndependentFloatParamCarrier {
                offset: 0x5020,
                bits: 32,
                bank_index: 1
            })
        );
        assert_eq!(
            aarch64.independent_float_param_carrier_for_name("d1"),
            Some(IndependentFloatParamCarrier {
                offset: 0x5020,
                bits: 64,
                bank_index: 1
            })
        );
        assert!(
            aarch64
                .independent_float_param_carrier_for_name("s2")
                .is_none()
        );
        assert!(
            aarch64
                .independent_float_param_carrier_for_name("q0")
                .is_none()
        );

        let arm_offsets: Vec<u64> = (0..16).map(|i| 0x300 + 4 * i).collect();
        let arm = AbiState::new(CallingConvention::Arm32, false, 4, 0)
            .with_float_params(Some(arm_offsets), false);
        assert_eq!(
            arm.independent_float_param_carrier_for_name("s0"),
            Some(IndependentFloatParamCarrier {
                offset: 0x300,
                bits: 32,
                bank_index: 0
            })
        );
        assert_eq!(
            arm.independent_float_param_carrier_for_name("d0"),
            Some(IndependentFloatParamCarrier {
                offset: 0x300,
                bits: 64,
                bank_index: 0
            })
        );
        assert_eq!(
            arm.independent_float_param_carrier_for_name("d4"),
            Some(IndependentFloatParamCarrier {
                offset: 0x320,
                bits: 64,
                bank_index: 8
            })
        );
        assert_eq!(
            arm.independent_float_param_carrier_for_name("s9"),
            Some(IndependentFloatParamCarrier {
                offset: 0x324,
                bits: 32,
                bank_index: 9
            })
        );
        // d8 starts beyond the 16 single-precision cspec parameter slots.
        assert!(arm.independent_float_param_carrier_for_name("d8").is_none());

        let win64 = AbiState::new(CallingConvention::WindowsX64, true, 8, 0)
            .with_float_params(Some(vec![0x1200]), true);
        assert!(
            win64
                .independent_float_param_carrier_for_name("xmm0_qa")
                .is_none()
        );
    }

    #[test]
    fn float_bank_positions_cover_every_view_of_a_register() {
        let aarch64 = AbiState::new(CallingConvention::AArch64, true, 8, 0)
            .with_float_params(Some(vec![0x5000, 0x5020]), false);
        for name in ["b1", "h1", "s1", "D1", "q1", "v1"] {
            assert_eq!(
                aarch64.independent_float_bank_positions(name),
                Some(1..2),
                "{name}"
            );
        }
        // Past the argument registers, but still a float register.
        assert_eq!(aarch64.independent_float_bank_positions("d2"), None);
        assert!(aarch64.is_float_register("d2"));
        for name in ["x0", "w1", "sp", "xzr"] {
            assert!(!aarch64.is_float_register(name), "{name}");
        }
        assert_eq!(aarch64.independent_float_bank_span(64), 1);

        // Arm32 counts its bank in single-precision registers.
        let arm = AbiState::new(CallingConvention::Arm32, false, 4, 0)
            .with_float_params(Some((0..16).map(|i| 0x300 + 4 * i).collect()), false);
        assert_eq!(arm.independent_float_bank_positions("s3"), Some(3..4));
        assert_eq!(arm.independent_float_bank_positions("d1"), Some(2..4));
        assert_eq!(arm.independent_float_bank_positions("q1"), Some(4..8));
        assert_eq!(arm.independent_float_bank_span(32), 1);
        assert_eq!(arm.independent_float_bank_span(64), 2);

        let sysv = AbiState::new(CallingConvention::SystemVAmd64, true, 8, 0)
            .with_float_params(Some(vec![0x1200, 0x1240]), false);
        assert_eq!(sysv.independent_float_bank_positions("XMM1_Qa"), Some(1..2));
        assert_eq!(sysv.independent_float_bank_positions("rdi"), None);

        // Win64 shares its slots with the integer registers: no bank.
        let win64 = AbiState::new(CallingConvention::WindowsX64, true, 8, 0)
            .with_float_params(Some(vec![0x1200]), true);
        assert_eq!(win64.independent_float_bank_positions("xmm0_qa"), None);
    }

    #[test]
    fn a_shared_slot_is_read_by_the_low_order_part_of_its_register() {
        let register = |name: &str, bits| {
            vec![FloatParamReg {
                name: name.to_string(),
                bits,
            }]
        };
        let mips = AbiState::new_with_cspec(
            CallingConvention::Mips64,
            true,
            8,
            0,
            Some(vec![0x20, 0x28]),
            None,
            None,
        )
        .with_float_params(Some(vec![0x1060, 0x1068]), true)
        .with_float_param_regs(Some(vec![register("f12", 64), register("f13", 64)]));
        for big_endian in [false, true] {
            let (low, high) = if big_endian { (4, 0) } else { (0, 4) };
            assert_eq!(
                mips.shared_float_param_slot(0x1068 + low, 4, big_endian),
                Some(1)
            );
            assert_eq!(mips.shared_float_param_slot(0x1060, 8, big_endian), Some(0));
            assert_eq!(
                mips.shared_float_param_slot(0x1060 + high, 4, big_endian),
                None
            );
            assert_eq!(mips.shared_float_param_slot(0x1060, 16, big_endian), None);
            assert_eq!(mips.shared_float_param_slot(0x1070, 8, big_endian), None);
        }
        assert!(mips.is_float_register("f24"));
        assert!(!mips.is_float_register("fcsr"));
        assert!(!mips.is_float_register("v0"));

        // One register for both classes says nothing about which one a read
        // sees; an independent bank has no slots to name.
        let one_file = AbiState::new_with_cspec(
            CallingConvention::Generic,
            true,
            8,
            0,
            Some(vec![0x30]),
            None,
            None,
        )
        .with_float_params(Some(vec![0x30]), true)
        .with_float_param_regs(Some(vec![register("r3", 64)]));
        assert_eq!(one_file.shared_float_param_slot(0x30, 8, false), None);
        let independent = mips.clone().with_float_params(Some(vec![0x1060]), false);
        assert_eq!(independent.shared_float_param_slot(0x1060, 8, false), None);
    }

    #[test]
    fn half_precision_views_carry_a_sixteen_bit_parameter() {
        let aarch64 = AbiState::new(CallingConvention::AArch64, true, 8, 0)
            .with_float_params(Some(vec![0x5000, 0x5020]), false);
        assert_eq!(
            aarch64.independent_float_param_carrier_for_name("h1"),
            Some(IndependentFloatParamCarrier {
                offset: 0x5020,
                bits: 16,
                bank_index: 1
            })
        );
    }

    #[test]
    fn hw_names_static_tables_and_case_insensitive_slot_lookup() {
        let win64 = AbiState::new(CallingConvention::WindowsX64, true, 8, 0)
            .with_float_params(Some(vec![0x1200, 0x1240]), true);
        assert_eq!(win64.param_slot_for_name("RcX"), Some(0));
        assert_eq!(win64.param_slot_for_name("R9D"), Some(3));
        assert_eq!(win64.float_param_slot_for_name("xmm0_qa"), Some(0));
        assert_eq!(win64.float_param_slot_for_name("XMM1_DA"), Some(1));
        assert_eq!(win64.param_hw_name(0).as_deref(), Some("RCX"));
        assert!(
            hw_names_for_offset(CallingConvention::Arm32, 0x20, 4)
                .iter()
                .any(|name| name.eq_ignore_ascii_case("R0"))
        );
    }
}
