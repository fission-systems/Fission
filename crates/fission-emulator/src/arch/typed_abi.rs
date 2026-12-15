//! Typed call layout for the little-endian 64-bit ABIs.
//!
//! Values are raw bits, not host floating-point values. The caller must supply
//! an independently known prototype; this module does not infer one from a
//! decompiled tree. Large/indirect composites and non-AAPCS64 record classification remain unmodeled. Fixed-prototype
//! SysV AMD64 additionally accepts 256/512-bit raw vectors and x87 extended values.

use super::CallingConvention;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedAbi {
    SysV64,
    Aapcs64,
    Win64,
}

/// Fundamental homogeneous aggregate member classes in ELF AAPCS64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomogeneousMember {
    F32,
    F64,
    Vector64,
    Vector128,
}

impl HomogeneousMember {
    pub const fn abi_type(self) -> AbiType {
        match self {
            Self::F32 => AbiType::F32,
            Self::F64 => AbiType::F64,
            Self::Vector64 => AbiType::Vector64,
            Self::Vector128 => AbiType::Vector128,
        }
    }
}

/// A trusted, naturally aligned homogeneous aggregate with one to four
/// tightly packed members. This is a classification result, NOT a record
/// layout classifier. Mixed members, padding and over-alignment must be
/// handled by a future general aggregate classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomogeneousAggregate {
    member: HomogeneousMember,
    count: u8,
}

impl HomogeneousAggregate {
    pub fn new(member: HomogeneousMember, count: u8) -> Option<Self> {
        (1..=4).contains(&count).then_some(Self { member, count })
    }
    pub const fn member(self) -> HomogeneousMember {
        self.member
    }
    pub const fn count(self) -> usize {
        self.count as usize
    }
    pub const fn member_bytes(self) -> usize {
        self.member.abi_type().bytes()
    }
}

/// Trusted, flattened record leaf with its byte offset. Nested records
/// can be flattened by the metadata owner before classification. This API
/// accepts ordinary nonoverlapping, naturally aligned fields, not unions,
/// bitfields, flexible arrays, packed or nontrivial C++ records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateField {
    pub offset: usize,
    pub ty: AbiType,
}

/// Small nonhomogeneous AAPCS64 composite passed by value in GPRs or memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmallComposite {
    size: u8,
    alignment: u8,
}

impl SmallComposite {
    pub const fn size(self) -> usize {
        self.size as usize
    }
    pub const fn alignment(self) -> usize {
        self.alignment as usize
    }
    pub fn register_count(self) -> usize {
        self.size().div_ceil(8)
    }
}

/// Classify a trusted naturally aligned, flattened record layout according
/// to the ELF AAPCS64 HFA/HVA and small composite rules. Refuse layouts
/// whose field kind or alignment is ambiguous, and larger nonhomogeneous
/// composites requiring caller allocation / indirect return.
pub fn classify_aapcs64_record(
    size: usize,
    alignment: usize,
    fields: &[AggregateField],
) -> Option<AbiType> {
    if fields.is_empty()
        || size == 0
        || !matches!(alignment, 1 | 2 | 4 | 8 | 16)
        || size % alignment != 0
    {
        return None;
    }
    let mut end = 0usize;
    let mut max_alignment = 1;
    let mut homogeneous = true;
    let first = fields[0].ty;
    for field in fields {
        let bytes = match field.ty {
            AbiType::I8
            | AbiType::I16
            | AbiType::I32
            | AbiType::I64
            | AbiType::F32
            | AbiType::F64
            | AbiType::Vector64
            | AbiType::Vector128 => field.ty.bytes(),
            _ => return None,
        };
        if field.offset < end || field.offset % bytes != 0 {
            return None;
        }
        end = field.offset.checked_add(bytes)?;
        if end > size {
            return None;
        }
        max_alignment = max_alignment.max(bytes);
        homogeneous &= field.ty == first;
    }
    if alignment != max_alignment || end.next_multiple_of(alignment) != size {
        return None;
    }
    let member = match first {
        AbiType::F32 => Some(HomogeneousMember::F32),
        AbiType::F64 => Some(HomogeneousMember::F64),
        AbiType::Vector64 => Some(HomogeneousMember::Vector64),
        AbiType::Vector128 => Some(HomogeneousMember::Vector128),
        _ => None,
    };
    if homogeneous
        && fields.len() <= 4
        && let Some(member) = member
    {
        // Do not silently downgrade a potential HFA with unmodeled padding
        // or over-alignment into the integer bank.
        if fields
            .iter()
            .enumerate()
            .any(|(i, f)| f.offset != i * first.bytes())
            || size != first.bytes() * fields.len()
        {
            return None;
        }
        return Some(AbiType::Homogeneous(HomogeneousAggregate::new(
            member,
            fields.len() as u8,
        )?));
    }
    if size > 16 {
        return None;
    }
    Some(AbiType::Composite(SmallComposite {
        size: size as u8,
        alignment: alignment as u8,
    }))
}

/// The supported fundamental types; vector widths are storage widths, not
/// lane types. Integer values use their low bits, independent of signedness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiType {
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    Vector64,
    Vector128,
    Vector256,
    Vector512,
    /// 80-bit x87 extended precision payload, not the 16-byte C object slot.
    X87Extended,
    Homogeneous(HomogeneousAggregate),
    Composite(SmallComposite),
}

impl AbiType {
    pub const fn bytes(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 | Self::Vector64 => 8,
            Self::Vector128 => 16,
            Self::Vector256 => 32,
            Self::Vector512 => 64,
            Self::X87Extended => 10,
            Self::Homogeneous(agg) => agg.member_bytes() * agg.count(),
            Self::Composite(agg) => agg.size(),
        }
    }

    pub const fn fits_scalar_carrier(self) -> bool {
        !matches!(
            self,
            Self::Homogeneous(_) | Self::Composite(_) | Self::X87Extended
        ) && self.bytes() <= 16
    }

    fn uses_vector_register(self, abi: TypedAbi) -> bool {
        match self {
            Self::F32 | Self::F64 | Self::Vector128 | Self::Vector256 | Self::Vector512 => true,
            // Win64 passes __m64 in integer slots.
            Self::Vector64 => abi != TypedAbi::Win64,
            _ => false,
        }
    }
}

/// A bit-exact scalar or short vector. No width is inferred from its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbiValue {
    pub ty: AbiType,
    pub bits: u128,
}

impl AbiValue {
    pub fn new(ty: AbiType, bits: u128) -> Option<Self> {
        let width = ty.bytes() * 8;
        if !ty.fits_scalar_carrier() || (width < 128 && bits >> width != 0) {
            return None;
        }
        Some(Self { ty, bits })
    }
}

/// An exact-width little-endian ABI value, including AVX/AVX-512 vectors.
/// Bytes are in ascending guest address order; no host FP or lane casting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiBytes {
    ty: AbiType,
    bytes: Vec<u8>,
}

impl AbiBytes {
    pub fn new(ty: AbiType, bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == ty.bytes()).then_some(Self { ty, bytes })
    }
    pub fn ty(&self) -> AbiType {
        self.ty
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiLocation {
    Register(&'static str),
    /// Byte offset from the callee's entry SP, including any return address
    /// and mandatory home area.
    Stack(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentLocation {
    Direct(AbiLocation),
    /// AAPCS64 HFA/HVA: one member in each consecutive V register.
    HomogeneousRegisters {
        first: u8,
        count: u8,
    },
    /// AAPCS64 nonhomogeneous small composite in contiguous X registers.
    CompositeRegisters {
        first: u8,
        count: u8,
    },
    /// Win64 __m128: the argument slot contains a pointer to a caller-owned,
    /// 16-byte aligned copy, not the vector itself.
    Indirect {
        pointer: AbiLocation,
        copy_offset: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedCallLayout {
    pub arguments: Vec<ArgumentLocation>,
    /// Exclusive end of the caller-owned area, relative to entry SP.
    pub stack_bytes: u64,
    /// Required SP modulo 16 at callee entry (8 after x86 CALL, 0 on AArch64).
    pub entry_sp_mod16: u64,
    /// Required alignment of the caller's SP before the call. Only spilled
    /// SysV wide vectors increase this beyond 16.
    pub entry_sp_alignment: u64,
}

impl TypedCallLayout {
    pub fn entry_sp_remainder(&self) -> u64 {
        if self.entry_sp_mod16 == 0 {
            0
        } else {
            self.entry_sp_alignment - 8
        }
    }
}

/// Variadic calling metadata additional to the ordinary register/stack slots.
/// The unnamed tail must already have undergone the language's default
/// argument promotions; this ABI layer never guesses source signedness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariadicCallLayout {
    pub frame: TypedCallLayout,
    /// SysV AMD64 AL: exact number of vector registers used (an allowed
    /// upper bound). None on ABIs without this hidden argument.
    pub vector_register_count: Option<u8>,
    /// Win64 duplicates register-passed floating arguments in positional GPRs.
    pub integer_copies: Vec<(usize, &'static str)>,
}

/// Register bits that must survive an ordinary call. Floating-point
/// environment setters need a separate explicit contract, not this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreservedFpRegister {
    pub name: &'static str,
    pub ty: AbiType,
    pub mask: u128,
}

const WIN_PRESERVED: &[&str] = &[
    "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];
const ARM_PRESERVED: &[&str] = &["q8", "q9", "q10", "q11", "q12", "q13", "q14", "q15"];

const XMM: &[&str] = &[
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
];
const YMM: &[&str] = &[
    "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
];
const ZMM: &[&str] = &[
    "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
];
pub(crate) const Q: &[&str] = &["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"];

// Align the absolute address, not the offset: SysV entry RSP is 8 mod 16.
fn align_offset(offset: u64, alignment: u64, entry_bias: u64) -> u64 {
    (offset + entry_bias).next_multiple_of(alignment) - entry_bias
}

impl TypedAbi {
    /// Registers whose low lanes carry FP/vector arguments, in ABI order.
    /// A wider alias (`ymm0`, `zmm0`) shares these low bytes.
    pub fn fp_argument_registers(self) -> &'static [&'static str] {
        match self {
            Self::SysV64 => XMM,
            Self::Win64 => &XMM[..4],
            Self::Aapcs64 => Q,
        }
    }

    /// Registers an FP/vector return value can occupy: SysV also returns an
    /// x87 `long double` in `st0`, and AAPCS64 returns up to four HFA/HVA
    /// members in `q0`..`q3`.
    pub fn fp_return_registers(self) -> &'static [&'static str] {
        match self {
            Self::SysV64 => &["xmm0", "xmm1", "st0"],
            Self::Win64 => &["xmm0"],
            Self::Aapcs64 => &["q0", "q1", "q2", "q3"],
        }
    }

    /// Preserved SIMD register slices and ordinary x86 FP control bits.
    /// SysV: all vector registers volatile. Win64: low 128 bits of XMM6–15.
    /// AAPCS64: only low 64 bits of V8–15. FPSR is volatile; FPCR has a
    /// separate platform/global-state contract and is not classified here.
    pub fn preserved_fp_registers(self) -> Vec<PreservedFpRegister> {
        let (names, ty, mask) = match self {
            Self::SysV64 => (&[][..], AbiType::Vector128, 0),
            Self::Win64 => (WIN_PRESERVED, AbiType::Vector128, u128::MAX),
            Self::Aapcs64 => (ARM_PRESERVED, AbiType::Vector64, u64::MAX.into()),
        };
        let mut regs: Vec<_> = names
            .iter()
            .map(|&name| PreservedFpRegister { name, ty, mask })
            .collect();
        if self != Self::Aapcs64 {
            regs.push(PreservedFpRegister {
                name: "MXCSR",
                ty: AbiType::I32,
                mask: 0xffc0,
            });
            regs.push(PreservedFpRegister {
                name: "FPUControlWord",
                ty: AbiType::I16,
                mask: 0x1f3f,
            });
        }
        regs
    }

    fn vector_registers(self, ty: AbiType) -> &'static [&'static str] {
        match self {
            Self::SysV64 => match ty {
                AbiType::Vector256 => YMM,
                AbiType::Vector512 => ZMM,
                _ => XMM,
            },
            Self::Win64 => &XMM[..4],
            Self::Aapcs64 => Q,
        }
    }

    /// The callee's fixed-prototype argument layout. The integer and vector
    /// counters are independent on SysV/AAPCS64, positional on Win64.
    pub(crate) fn layout(self, cc: &dyn CallingConvention, types: &[AbiType]) -> TypedCallLayout {
        let gprs = cc.arg_regs();
        let entry_bias = if self == Self::Aapcs64 { 0 } else { 8 };
        let mut stack = cc.stack_arg_offset(0);
        let mut alignment = 16;
        let mut int_index = 0usize;
        let mut fp_index = 0;
        let mut direct = Vec::with_capacity(types.len());

        for (position, &ty) in types.iter().enumerate() {
            if let AbiType::Homogeneous(agg) = ty {
                // Only the AAPCS64 byte API admits this classification.
                debug_assert_eq!(self, Self::Aapcs64);
                if fp_index + agg.count() <= Q.len() {
                    direct.push(ArgumentLocation::HomogeneousRegisters {
                        first: fp_index as u8,
                        count: agg.count,
                    });
                    fp_index += agg.count();
                } else {
                    // C.3: abandon the remaining vector registers. C.4:
                    // round NSAA up to 8 or 16 as required by alignment.
                    fp_index = Q.len();
                    stack = align_offset(stack, agg.member_bytes().max(8) as u64, entry_bias);
                    direct.push(ArgumentLocation::Direct(AbiLocation::Stack(stack)));
                    stack += (ty.bytes() as u64).next_multiple_of(8);
                }
                continue;
            }
            if let AbiType::Composite(agg) = ty {
                debug_assert_eq!(self, Self::Aapcs64);
                if agg.alignment() == 16 {
                    int_index = int_index.next_multiple_of(2);
                }
                let count = agg.register_count();
                if int_index + count <= gprs.len() {
                    direct.push(ArgumentLocation::CompositeRegisters {
                        first: int_index as u8,
                        count: count as u8,
                    });
                    int_index += count;
                } else {
                    int_index = gprs.len();
                    stack = align_offset(stack, agg.alignment().max(8) as u64, entry_bias);
                    direct.push(ArgumentLocation::Direct(AbiLocation::Stack(stack)));
                    stack += (agg.size() as u64).next_multiple_of(8);
                }
                continue;
            }
            if ty == AbiType::X87Extended {
                // SysV X87/X87UP arguments are memory-class, with a
                // 16-byte object slot containing ten meaningful bytes.
                debug_assert_eq!(self, Self::SysV64);
                stack = align_offset(stack, 16, entry_bias);
                direct.push(ArgumentLocation::Direct(AbiLocation::Stack(stack)));
                stack += 16;
                continue;
            }
            let indirect = self == Self::Win64 && ty == AbiType::Vector128;
            let fp = !indirect && ty.uses_vector_register(self);
            let bank = if fp { self.vector_registers(ty) } else { gprs };
            let index = if self == Self::Win64 {
                position
            } else if fp {
                let index = fp_index;
                fp_index += 1;
                index
            } else {
                let index = int_index;
                int_index += 1;
                index
            };
            let location = if let Some(reg) = bank.get(index) {
                AbiLocation::Register(reg)
            } else {
                let size = if indirect { 8 } else { ty.bytes() as u64 };
                alignment = alignment.max(size);
                // Before CALL the outgoing stack is aligned to the largest
                // spilled vector. At callee entry RSP = alignment - 8
                // modulo alignment. Narrow slot offsets are unchanged.
                let slot_bias = if entry_bias == 8 && size > 16 {
                    size - 8
                } else {
                    entry_bias
                };
                stack = align_offset(stack, size.max(8), slot_bias);
                let offset = stack;
                stack += size.max(8);
                AbiLocation::Stack(offset)
            };
            direct.push(if indirect {
                ArgumentLocation::Indirect {
                    pointer: location,
                    copy_offset: 0,
                }
            } else {
                ArgumentLocation::Direct(location)
            });
        }

        // Copies live after every ordinary overflow slot, so they do not
        // change the offsets of later (possibly stack-passed) arguments.
        let arguments = direct
            .into_iter()
            .map(|location| {
                if let ArgumentLocation::Indirect { pointer, .. } = location {
                    stack = align_offset(stack, 16, entry_bias);
                    let copy_offset = stack;
                    stack += 16;
                    ArgumentLocation::Indirect {
                        pointer,
                        copy_offset,
                    }
                } else {
                    location
                }
            })
            .collect();
        TypedCallLayout {
            arguments,
            stack_bytes: stack,
            entry_sp_mod16: entry_bias,
            entry_sp_alignment: alignment,
        }
    }

    /// ELF AAPCS64 uses the same argument slots for the unnamed tail;
    /// this deliberately does not cover Darwin or Windows ARM64 varargs.
    pub(crate) fn variadic_layout(
        self,
        cc: &dyn CallingConvention,
        types: &[AbiType],
        fixed_count: usize,
    ) -> Option<VariadicCallLayout> {
        if types.iter().any(|ty| !ty.fits_scalar_carrier()) {
            return None;
        }
        let tail = types.get(fixed_count..)?;
        if tail
            .iter()
            .any(|ty| matches!(ty, AbiType::I8 | AbiType::I16 | AbiType::F32))
        {
            return None;
        }
        let frame = self.layout(cc, types);
        let vector_register_count = (self == Self::SysV64).then(|| {
            frame
                .arguments
                .iter()
                .filter(|loc| {
                    matches!(loc, ArgumentLocation::Direct(AbiLocation::Register(name))
                    if XMM.contains(name))
                })
                .count() as u8
        });
        let integer_copies = if self == Self::Win64 {
            types
                .iter()
                .enumerate()
                .take(cc.arg_regs().len())
                .filter(|(_, ty)| matches!(ty, AbiType::F32 | AbiType::F64))
                .map(|(i, _)| (i, cc.arg_regs()[i]))
                .collect()
        } else {
            Vec::new()
        };
        Some(VariadicCallLayout {
            frame,
            vector_register_count,
            integer_copies,
        })
    }

    pub(crate) fn return_location(self, cc: &dyn CallingConvention, ty: AbiType) -> AbiLocation {
        AbiLocation::Register(if ty == AbiType::X87Extended {
            "ST0"
        } else if ty.uses_vector_register(self) {
            self.vector_registers(ty)[0]
        } else {
            cc.return_reg()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Aarch64Cc, SysV64Cc, Win64Cc};
    use super::*;

    fn reg(name: &'static str) -> ArgumentLocation {
        ArgumentLocation::Direct(AbiLocation::Register(name))
    }

    fn stack(offset: u64) -> ArgumentLocation {
        ArgumentLocation::Direct(AbiLocation::Stack(offset))
    }

    #[test]
    fn classify_small_records_and_keep_gpr_and_fp_banks_independent() {
        use AbiType::*;
        let record = |size, alignment, members: &[(usize, AbiType)]| {
            classify_aapcs64_record(
                size,
                alignment,
                &members
                    .iter()
                    .map(|&(offset, ty)| AggregateField { offset, ty })
                    .collect::<Vec<_>>(),
            )
        };
        let hfa = record(16, 8, &[(0, F64), (8, F64)]).unwrap();
        assert!(matches!(hfa, Homogeneous(_)));
        let mixed = record(16, 8, &[(0, F64), (8, I32)]).unwrap();
        assert!(matches!(mixed, Composite(_)));
        assert!(record(8, 4, &[(0, F32), (2, I32)]).is_none());
        assert!(record(24, 8, &[(0, F64), (8, I64), (16, I64)]).is_none());
        let t = [F32, I64, mixed, hfa, I32];
        let plan = TypedAbi::Aapcs64.layout(&Aarch64Cc, &t);
        assert_eq!(
            plan.arguments,
            [
                reg("q0"),
                reg("x0"),
                ArgumentLocation::CompositeRegisters { first: 1, count: 2 },
                ArgumentLocation::HomogeneousRegisters { first: 1, count: 2 },
                reg("x3")
            ]
        );
        let mut exhausted = vec![I64; 7];
        exhausted.extend([mixed, I32, F64]);
        let plan = TypedAbi::Aapcs64.layout(&Aarch64Cc, &exhausted);
        assert_eq!(&plan.arguments[7..], &[stack(0), stack(16), reg("q0")]);
        assert_eq!(plan.stack_bytes, 24);
    }

    #[test]
    fn sysv_x87_extended_uses_memory_without_consuming_registers() {
        use AbiType::*;
        let types = [X87Extended, F64, I64, X87Extended];
        let plan = TypedAbi::SysV64.layout(&SysV64Cc, &types);
        assert_eq!(
            plan.arguments,
            [stack(8), reg("xmm0"), reg("rdi"), stack(24)]
        );
        assert_eq!(plan.stack_bytes, 40);
        assert_eq!(plan.entry_sp_alignment, 16);
        assert_eq!(
            TypedAbi::SysV64.return_location(&SysV64Cc, X87Extended),
            AbiLocation::Register("ST0")
        );
        assert!(AbiValue::new(X87Extended, 0).is_none());
        assert!(AbiBytes::new(X87Extended, vec![0; 10]).is_some());
        assert!(AbiBytes::new(X87Extended, vec![0; 16]).is_none());
        assert!(
            TypedAbi::SysV64
                .variadic_layout(&SysV64Cc, &types, 4)
                .is_none()
        );
    }

    #[test]
    fn independent_banks_and_full_width_vector_returns() {
        use AbiType::*;
        let types = [F32, I32, Vector128, I64, F64];
        let sysv = TypedAbi::SysV64.layout(&SysV64Cc, &types);
        assert_eq!(
            sysv.arguments,
            [
                reg("xmm0"),
                reg("rdi"),
                reg("xmm1"),
                reg("rsi"),
                reg("xmm2")
            ]
        );
        let arm = TypedAbi::Aapcs64.layout(&Aarch64Cc, &types);
        assert_eq!(
            arm.arguments,
            [reg("q0"), reg("x0"), reg("q1"), reg("x1"), reg("q2")]
        );
        assert_eq!(
            TypedAbi::SysV64.return_location(&SysV64Cc, Vector128),
            AbiLocation::Register("xmm0")
        );
        assert_eq!(
            TypedAbi::Aapcs64.return_location(&Aarch64Cc, F64),
            AbiLocation::Register("q0")
        );
    }

    #[test]
    fn exhausted_vector_bank_does_not_consume_integer_registers() {
        use AbiType::*;
        let mut types = vec![F64; 9];
        types.extend([I64, Vector128, F32]);
        let sysv = TypedAbi::SysV64.layout(&SysV64Cc, &types);
        assert_eq!(
            &sysv.arguments[8..],
            &[stack(8), reg("rdi"), stack(24), stack(40)]
        );
        assert_eq!(sysv.stack_bytes, 48);
        let arm = TypedAbi::Aapcs64.layout(&Aarch64Cc, &types);
        assert_eq!(
            &arm.arguments[8..],
            &[stack(0), reg("x0"), stack(16), stack(32)]
        );
        assert_eq!(arm.stack_bytes, 40);
    }

    #[test]
    fn win64_position_and_indirect_copies_do_not_overlap_stack_args() {
        use AbiType::*;
        let layout = TypedAbi::Win64.layout(&Win64Cc, &[I32, F64, Vector128, F32, F64, Vector128]);
        assert_eq!(
            layout.arguments,
            [
                reg("rcx"),
                reg("xmm1"),
                ArgumentLocation::Indirect {
                    pointer: AbiLocation::Register("r8"),
                    copy_offset: 56
                },
                reg("xmm3"),
                stack(40),
                ArgumentLocation::Indirect {
                    pointer: AbiLocation::Stack(48),
                    copy_offset: 72
                },
            ]
        );
        assert_eq!(layout.stack_bytes, 88);
        assert_eq!(
            TypedAbi::Win64.return_location(&Win64Cc, Vector128),
            AbiLocation::Register("xmm0")
        );
        assert_eq!(
            TypedAbi::Win64.return_location(&Win64Cc, Vector64),
            AbiLocation::Register("rax")
        );
    }

    #[test]
    fn variadic_register_metadata_and_promoted_tail() {
        use AbiType::*;
        let types = [F32, I64, F64, Vector128, F64];
        let win = TypedAbi::Win64
            .variadic_layout(&Win64Cc, &types, 2)
            .unwrap();
        assert_eq!(win.integer_copies, [(0, "rcx"), (2, "r8")]);
        assert_eq!(win.vector_register_count, None);
        assert_eq!(win.frame, TypedAbi::Win64.layout(&Win64Cc, &types));
        let sysv = TypedAbi::SysV64
            .variadic_layout(&SysV64Cc, &types, 2)
            .unwrap();
        assert_eq!(sysv.vector_register_count, Some(4));
        assert!(sysv.integer_copies.is_empty());
        assert_eq!(
            TypedAbi::SysV64
                .variadic_layout(&SysV64Cc, &[F64; 10], 0)
                .unwrap()
                .vector_register_count,
            Some(8)
        );
        let arm = TypedAbi::Aapcs64
            .variadic_layout(&Aarch64Cc, &types, 2)
            .unwrap();
        assert_eq!(arm.frame, TypedAbi::Aapcs64.layout(&Aarch64Cc, &types));
        assert_eq!(arm.vector_register_count, None);
        assert!(
            TypedAbi::Win64
                .variadic_layout(&Win64Cc, &[F32], 0)
                .is_none()
        );
        assert!(
            TypedAbi::SysV64
                .variadic_layout(&SysV64Cc, &[I16], 0)
                .is_none()
        );
        assert!(
            TypedAbi::Aapcs64
                .variadic_layout(&Aarch64Cc, &[I64], 2)
                .is_none()
        );
    }

    #[test]
    fn preserved_fp_carriers_have_abi_specific_masks() {
        let sysv = TypedAbi::SysV64.preserved_fp_registers();
        assert_eq!(sysv.len(), 2);
        assert_eq!(sysv[0].mask, 0xffc0);
        let win = TypedAbi::Win64.preserved_fp_registers();
        assert_eq!(win.len(), 12);
        assert_eq!(
            win[0],
            PreservedFpRegister {
                name: "xmm6",
                ty: AbiType::Vector128,
                mask: u128::MAX
            }
        );
        assert_eq!(win[9].name, "xmm15");
        let arm = TypedAbi::Aapcs64.preserved_fp_registers();
        assert_eq!(arm.len(), 8);
        assert_eq!(
            arm[0],
            PreservedFpRegister {
                name: "q8",
                ty: AbiType::Vector64,
                mask: u64::MAX.into()
            }
        );
        assert_eq!(arm[7].name, "q15");
    }

    #[test]
    fn sysv_wide_vectors_share_bank_and_raise_stack_alignment_only_when_spilled() {
        use AbiType::*;
        let direct = TypedAbi::SysV64.layout(&SysV64Cc, &[F64, Vector256, Vector512, Vector128]);
        assert_eq!(
            direct.arguments,
            [reg("xmm0"), reg("ymm1"), reg("zmm2"), reg("xmm3")]
        );
        assert_eq!(direct.entry_sp_alignment, 16);
        let mut types = vec![F64; 9];
        types.extend([Vector256, F64, Vector512, Vector128]);
        let spill = TypedAbi::SysV64.layout(&SysV64Cc, &types);
        assert_eq!(
            &spill.arguments[8..],
            &[stack(8), stack(40), stack(72), stack(136), stack(200)]
        );
        assert_eq!(spill.entry_sp_alignment, 64);
        assert_eq!(spill.entry_sp_remainder(), 56);
        for (ty, loc) in types.iter().zip(&spill.arguments) {
            if let ArgumentLocation::Direct(AbiLocation::Stack(offset)) = loc {
                assert_eq!(
                    (spill.entry_sp_remainder() + offset) % ty.bytes().max(8) as u64,
                    0
                );
            }
        }
        assert_eq!(
            TypedAbi::SysV64.return_location(&SysV64Cc, Vector512),
            AbiLocation::Register("zmm0")
        );
        assert!(AbiValue::new(Vector512, 0).is_none());
        assert!(AbiBytes::new(Vector512, vec![0; 32]).is_none());
        assert!(
            TypedAbi::SysV64
                .variadic_layout(&SysV64Cc, &[Vector256], 1)
                .is_none()
        );
    }

    #[test]
    fn homogeneous_aggregate_registers_are_atomic_and_spills_exhaust_vector_bank() {
        use AbiType::*;
        let hfa = Homogeneous(HomogeneousAggregate::new(HomogeneousMember::F32, 3).unwrap());
        let hva = Homogeneous(HomogeneousAggregate::new(HomogeneousMember::Vector128, 2).unwrap());
        let layout = TypedAbi::Aapcs64.layout(&Aarch64Cc, &[I64, F64, hfa, hva, F32]);
        assert_eq!(
            layout.arguments,
            [
                reg("x0"),
                reg("q0"),
                ArgumentLocation::HomogeneousRegisters { first: 1, count: 3 },
                ArgumentLocation::HomogeneousRegisters { first: 4, count: 2 },
                reg("q6")
            ]
        );
        let mut types = vec![F64; 6];
        types.extend([hfa, F32, I64, hva]);
        let layout = TypedAbi::Aapcs64.layout(&Aarch64Cc, &types);
        assert_eq!(
            &layout.arguments[6..],
            &[stack(0), stack(16), reg("x0"), stack(32)]
        );
        assert_eq!(layout.stack_bytes, 64);
        assert_eq!(layout.entry_sp_alignment, 16);
        assert!(HomogeneousAggregate::new(HomogeneousMember::F64, 0).is_none());
        assert!(HomogeneousAggregate::new(HomogeneousMember::Vector128, 5).is_none());
        assert!(AbiValue::new(hfa, 0).is_none());
    }

    #[test]
    fn raw_values_never_round_trip_through_host_floats_or_truncate_vectors() {
        assert_eq!(
            AbiValue::new(AbiType::F32, 0x7fc0_1234).unwrap().bits,
            0x7fc0_1234
        );
        assert!(AbiValue::new(AbiType::F32, 1 << 32).is_none());
        assert_eq!(
            AbiValue::new(AbiType::Vector128, u128::MAX).unwrap().bits,
            u128::MAX
        );
    }
}
