use crate::float_ops::{FloatBinOp, FloatUnOp, float_binop_bits, float_unop_bits};
use crate::fp_environment::{
    FpEnvironment, FpRegisters, X87Integral, is_subnormal, is_x87_denormal, is_x87_modelled,
};
use crate::pcode::state::MachineState;
use crate::softfloat::{self, Format, IntegralRound};
use anyhow::Result;
use fission_pcode_ir::ExtendedOp;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

/// The flat op index a resolved intra-block branch names.
///
/// `remap_relative_branches` turns a *relative* p-code branch into an absolute
/// index into the flattened block, and writes it to `constant_val` while
/// leaving `offset` holding the original signed delta -- the JIT's own codegen
/// reads `constant_val` for exactly that reason. Reading `offset` here instead
/// meant a backward branch came back as a huge unsigned index: `tzcnt`'s
/// bit-scan loop jumped out of range, the interpreter treated that as falling
/// out of the block, and the ops that write the result register never ran. The
/// two engines have to read the same field or they are not running the same
/// program.
fn branch_target_index(dest: &Varnode) -> usize {
    if dest.is_constant {
        dest.constant_val.max(0) as usize
    } else {
        dest.offset as usize
    }
}

pub enum StepResult {
    Next,
    Branch(u64),
    BranchRel(usize),
    /// A `CallOther` (USEROP) op was encountered.
    /// The emulator's main loop resolves the userop name and calls `dispatch_userop`.
    CallOther {
        userop_id: u32,
        input_vals: Vec<u64>,
        output_size: u32,
    },
    /// A conditional branch was evaluated.
    CBranch {
        condition_val: bool,
        /// SymNodeId of the condition AST node, if the condition was tainted.
        condition_node: Option<fission_solver::ast::SymNodeId>,
        /// The target if condition is true. If it's a relative offset within pcode, `rel_idx` is Some.
        true_rel_idx: Option<usize>,
        true_addr: Option<u64>,
    },
}

pub struct Evaluator<'a> {
    pub state: &'a mut MachineState,
    pub solver: &'a mut fission_solver::Solver,
    /// Set when `step` met an opcode it does not implement, which it treats as
    /// a no-op. The caller owns the metrics, so it reads this back rather than
    /// the evaluator reporting it -- and something must, or the run produces a
    /// wrong answer without saying so.
    pub unimplemented: Option<PcodeOpcode>,
    pub(crate) fp_environment: Option<FpEnvironment>,
    pub(crate) fp_status: Option<u64>,
    /// Fused multiply-add picks its NaN as Arm's `FPMulAdd` does.
    pub(crate) arm32_nan_order: bool,
    /// Architectural NaN payload propagation rule for binary float ops.
    pub nan_policy: crate::arch::NanPolicy,
    /// The NaN an invalid float operation produces on the guest.
    pub default_nan: crate::arch::DefaultNan,
    /// What `FLOAT_TRUNC` yields for a float with no integer of the output
    /// width.
    pub trunc_overflow: crate::arch::TruncOverflow,
    /// Bytes per unit of an indirect branch, call or return target
    /// ([`crate::arch::ArchInfo::indirect_target_scale`]).
    pub indirect_target_scale: u64,
    /// Whether float ops can be computed as IEEE 754 on the guest.
    pub float_arithmetic: crate::arch::FloatArithmetic,
    /// Whether `step` reads and writes the shadow layer itself, treating each
    /// shadow id as a solver node.
    ///
    /// True for a caller that drives the evaluator on its own. False under
    /// the emulator's interpreter, which propagates the shadow after every op
    /// through the mode's own layer -- taint sets or symbolic nodes. Left on
    /// there, a taint set id was read as a solver node: a store through a
    /// tainted pointer panicked looking it up.
    pub track_shadow: bool,
    /// The program's constant pool, which `CPOOLREF` is answered from
    /// (ADR 0030). `None` for a caller with no program: every `CPOOLREF` is
    /// then unresolved.
    pub cpool: Option<CpoolContext<'a>>,
}

/// What `CPOOLREF` needs of the loaded program: the SLEIGH language (whose
/// tag numbers the op uses) and the loader's pool records.
#[derive(Debug, Clone, Copy)]
pub struct CpoolContext<'a> {
    pub language_id: &'a str,
    /// In `LoadedBinary::pool_records` order (sorted by `(space, token)`).
    pub records: &'a [fission_loader::loader::PoolRecord],
}

impl<'a> Evaluator<'a> {
    pub fn new(state: &'a mut MachineState, solver: &'a mut fission_solver::Solver) -> Self {
        Self {
            state,
            solver,
            unimplemented: None,
            fp_environment: None,
            fp_status: None,
            arm32_nan_order: false,
            nan_policy: crate::arch::NanPolicy::FirstOperand,
            default_nan: crate::arch::DefaultNan::Negative,
            trunc_overflow: crate::arch::TruncOverflow::default(),
            indirect_target_scale: 1,
            float_arithmetic: crate::arch::FloatArithmetic::default(),
            track_shadow: true,
            cpool: None,
        }
    }

    /// An evaluator that computes concrete values only and leaves the shadow
    /// layer to its caller. See [`Self::track_shadow`].
    pub fn concrete(state: &'a mut MachineState, solver: &'a mut fission_solver::Solver) -> Self {
        Self {
            track_shadow: false,
            ..Self::new(state, solver)
        }
    }

    pub fn with_nan_policy(mut self, policy: crate::arch::NanPolicy) -> Self {
        self.nan_policy = policy;
        self
    }

    pub fn with_default_nan(mut self, default_nan: crate::arch::DefaultNan) -> Self {
        self.default_nan = default_nan;
        self
    }

    pub fn with_indirect_target_scale(mut self, bytes: u64) -> Self {
        self.indirect_target_scale = bytes;
        self
    }

    pub fn with_trunc_overflow(mut self, rule: crate::arch::TruncOverflow) -> Self {
        self.trunc_overflow = rule;
        self
    }

    pub fn with_float_arithmetic(mut self, arithmetic: crate::arch::FloatArithmetic) -> Self {
        self.float_arithmetic = arithmetic;
        self
    }

    pub fn with_cpool(mut self, cpool: Option<CpoolContext<'a>>) -> Self {
        self.cpool = cpool;
        self
    }

    // ── Varnode I/O ───────────────────────────────────────────────────────────

    pub(crate) fn read_varnode_u64(&mut self, vn: &Varnode) -> Result<u64> {
        if vn.is_constant {
            // Same masking the JIT applies: a constant is a value of its
            // declared size, and `constant_val` holds the signed form.
            // Unmasked, `const(-1:4)` is 0xFFFF_FFFF_FFFF_FFFF next to a
            // 4-byte register, and the subtraction that x86 `cmp` lowers to
            // overflows its declared width.
            let raw = vn.constant_val as u64;
            return Ok(if vn.size >= 8 || vn.size == 0 {
                raw
            } else {
                raw & ((1u64 << ((vn.size as u32) * 8)) - 1)
            });
        }
        let size = vn.size as usize;
        let big_endian = self.state.spaces_layout.big_endian;
        if size <= 8 {
            // Into a stack buffer: this is the read behind nearly every op,
            // and `read_space` allocates a `Vec` for each one.
            let mut buf = [0u8; 8];
            self.state
                .read_into(vn.space_id, vn.offset, &mut buf[..size])?;
            return Ok(crate::pcode::state::decode_u64(&buf[..size], big_endian));
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        if big_endian {
            let tail_start = data.len().saturating_sub(8);
            Ok(crate::pcode::state::be_load(&data[tail_start..]))
        } else {
            Ok(le_bytes_to_u64(&data))
        }
    }

    /// Every byte of a varnode, however wide.
    ///
    /// `read_varnode_u64` stops at eight, which is right for arithmetic and
    /// wrong for anything that just moves data: an XMM register is sixteen
    /// bytes and a YMM is thirty-two, so a 16-byte `COPY` truncated to 8 left
    /// the top half of the destination holding whatever was there before.
    /// SSE `strlen` is where that shows up -- `pcmpeqb` compares all sixteen,
    /// and half of them were stale.
    pub(crate) fn read_varnode_bytes(&mut self, vn: &Varnode) -> Result<Vec<u8>> {
        let size = vn.size as usize;
        if vn.is_constant {
            let big_endian = self.state.spaces_layout.big_endian;
            let mut out = vec![0u8; size];
            if big_endian {
                let bytes = (vn.constant_val as u64).to_be_bytes();
                let take = size.min(8);
                out[size - take..].copy_from_slice(&bytes[8 - take..]);
            } else {
                let bytes = (vn.constant_val as u64).to_le_bytes();
                for (slot, b) in out.iter_mut().zip(bytes) {
                    *slot = b;
                }
            }
            return Ok(out);
        }
        self.state.read_space(vn.space_id, vn.offset, size)
    }

    pub(crate) fn write_varnode_bytes(&mut self, vn: &Varnode, data: &[u8]) -> Result<()> {
        let size = (vn.size as usize).min(data.len());
        self.state
            .write_space(vn.space_id, vn.offset, &data[..size])
    }

    /// Whether this op has to be done a byte at a time.
    fn is_wide(vn: &Varnode) -> bool {
        vn.size > 8
    }

    /// A varnode's value as a `u128`, zero-extended from its own width.
    ///
    /// Meaningful up to sixteen bytes. Wider than that -- a YMM at 32, a ZMM at
    /// 64 -- goes through `try_step_wide_bytes` one little-endian byte at a time.
    pub(crate) fn read_varnode_u128(&mut self, vn: &Varnode) -> Result<u128> {
        if vn.is_constant {
            // A p-code constant is an unsigned 64-bit offset, zero-extended when the varnode is wider.
            return Ok(truncate_u128(u128::from(vn.constant_val as u64), vn.size));
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        let mut bytes = [0u8; 16];
        let take = data.len().min(16);
        if self.state.spaces_layout.big_endian {
            let src_start = data.len() - take;
            bytes[16 - take..].copy_from_slice(&data[src_start..]);
            Ok(u128::from_be_bytes(bytes))
        } else {
            bytes[..take].copy_from_slice(&data[..take]);
            Ok(u128::from_le_bytes(bytes))
        }
    }

    pub(crate) fn write_varnode_u128(&mut self, vn: &Varnode, val: u128) -> Result<()> {
        let size = (vn.size as usize).min(16);
        if self.state.spaces_layout.big_endian {
            let bytes = val.to_be_bytes();
            self.state
                .write_space(vn.space_id, vn.offset, &bytes[16 - size..])
        } else {
            let bytes = val.to_le_bytes();
            self.state
                .write_space(vn.space_id, vn.offset, &bytes[..size])
        }
    }

    fn max_varnode_size(op: &PcodeOp) -> u32 {
        let out_size = op.output.as_ref().map_or(0, |vn| vn.size);
        op.inputs.iter().fold(out_size, |acc, vn| acc.max(vn.size))
    }

    /// Does this op belong in the 128-bit fast path (max operand in 9..=16 bytes)?
    ///
    /// Mixed 16- and 32-byte ops (such as `t:32 = INT_ZEXT xmm:16` or
    /// `xmm:16 = SUBPIECE t:32, 16`) must NOT enter `try_step_u128`, because
    /// `read_varnode_u128` truncates any operand wider than 16 bytes.
    fn needs_u128(op: &PcodeOp) -> bool {
        let max = Self::max_varnode_size(op);
        max > 8 && max <= 16
    }

    fn u128_opcode(opcode: PcodeOpcode) -> bool {
        use PcodeOpcode as Op;
        matches!(
            opcode,
            Op::IntAdd
                | Op::PtrAdd
                | Op::IntSub
                | Op::PtrSub
                | Op::IntMult
                | Op::IntAnd
                | Op::IntOr
                | Op::IntXor
                | Op::IntDiv
                | Op::IntRem
                | Op::IntSDiv
                | Op::IntSRem
                | Op::IntLeft
                | Op::IntRight
                | Op::IntSRight
                | Op::IntNegate
                | Op::Int2Comp
                | Op::IntEqual
                | Op::IntNotEqual
                | Op::IntLess
                | Op::IntLessEqual
                | Op::IntSLess
                | Op::IntSLessEqual
                | Op::IntZExt
                | Op::IntSExt
                | Op::SubPiece
                | Op::Piece
                | Op::IntCarry
                | Op::IntSCarry
                | Op::IntSBorrow
                | Op::LzCount
        )
    }

    fn wide_bytes_opcode(opcode: PcodeOpcode) -> bool {
        use PcodeOpcode as Op;
        matches!(
            opcode,
            Op::IntLeft
                | Op::IntRight
                | Op::IntSRight
                | Op::IntAnd
                | Op::IntOr
                | Op::IntXor
                | Op::IntNegate
                | Op::IntZExt
                | Op::IntSExt
                | Op::SubPiece
                | Op::Piece
                | Op::IntAdd
                | Op::IntSub
                | Op::Int2Comp
                | Op::IntEqual
                | Op::IntNotEqual
                | Op::IntLess
                | Op::IntLessEqual
                | Op::IntSLess
                | Op::IntSLessEqual
                | Op::LzCount
                | Op::PopCount
                | Op::IntMult
                | Op::IntDiv
                | Op::IntSDiv
                | Op::IntRem
                | Op::IntSRem
                | Op::IntCarry
                | Op::IntSCarry
                | Op::IntSBorrow
        )
    }

    /// Wide integer dispatch (>8 bytes): routes 9..=16-byte ops through `u128`
    /// and >16-byte ops (e.g., 32-byte temporaries from `PALIGNR` or AVX/SVE
    /// extensions) through arbitrary-width little-endian byte evaluation.
    pub(crate) fn try_step_wide(&mut self, op: &PcodeOp) -> Result<bool> {
        if op.output.is_none() {
            return Ok(false);
        }
        let max_size = Self::max_varnode_size(op);
        if max_size > 16 {
            // Integer arithmetic with no wide form (`PTRADD`, `PTRSUB`) must
            // not fall through to the `u64` arms, which would truncate it.
            if Self::u128_opcode(op.opcode) && !Self::wide_bytes_opcode(op.opcode) {
                self.unimplemented = Some(op.opcode);
                return Ok(true);
            }
            self.try_step_wide_bytes(op)
        } else if max_size > 8 {
            self.try_step_u128(op)
        } else {
            Ok(false)
        }
    }

    /// The 128-bit integer path.
    ///
    /// Returns whether it handled the op. Everything it does not handle falls
    /// through to the `u64` arms, which is correct for ops whose wide operand
    /// is only being moved (`COPY`, `LOAD`, `STORE` already go byte-wise) and
    /// merely unimplemented for the rest.
    ///
    /// # Why this exists as one block rather than an arm per opcode
    ///
    /// Both engines truncated a wide varnode to its low eight bytes. For
    /// `pxor xmm0, xmm0` that leaves the top half of the register holding
    /// whatever was there before; for x86-64's `div r64`, whose dividend is
    /// the 128-bit `RDX:RAX`, it silently drops `RDX`. The second is not an
    /// exotic-SIMD problem at all -- it is every 64-bit division in every
    /// program, right only while `RDX` happens to be zero.
    pub(crate) fn try_step_u128(&mut self, op: &PcodeOp) -> Result<bool> {
        use PcodeOpcode as Op;
        if !(op.output.is_some() && Self::needs_u128(op) && Self::u128_opcode(op.opcode)) {
            return Ok(false);
        }
        let out = op.output.clone().expect("checked above");

        // Signed operands are sign-extended from their own varnode width, not
        // from 128 bits: `IntSLess` on two 16-byte values is already full
        // width, but on a 9-byte one it is not.
        let signed = |val: u128, size: u32| -> i128 {
            let bits = (size as u32).saturating_mul(8).min(128);
            if bits == 0 || bits >= 128 {
                val as i128
            } else {
                let shift = 128 - bits;
                ((val << shift) as i128) >> shift
            }
        };

        let input =
            |me: &mut Self, n: usize| -> Result<u128> { me.read_varnode_u128(&op.inputs[n]) };

        macro_rules! binary {
            (|$a:ident, $b:ident| $body:expr) => {{
                let $a = input(self, 0)?;
                let $b = input(self, 1)?;
                let value: u128 = $body;
                self.write_varnode_u128(&out, value)?;
            }};
        }
        macro_rules! signed_binary {
            (|$a:ident, $b:ident| $body:expr) => {{
                let $a = signed(input(self, 0)?, op.inputs[0].size);
                let $b = signed(input(self, 1)?, op.inputs[1].size);
                let value: i128 = $body;
                self.write_varnode_u128(&out, value as u128)?;
            }};
        }
        macro_rules! predicate {
            (|$a:ident, $b:ident| $body:expr) => {{
                let $a = input(self, 0)?;
                let $b = input(self, 1)?;
                let value: bool = $body;
                self.write_varnode_u128(&out, u128::from(value))?;
            }};
        }
        macro_rules! signed_predicate {
            (|$a:ident, $b:ident| $body:expr) => {{
                let $a = signed(input(self, 0)?, op.inputs[0].size);
                let $b = signed(input(self, 1)?, op.inputs[1].size);
                let value: bool = $body;
                self.write_varnode_u128(&out, u128::from(value))?;
            }};
        }

        match op.opcode {
            Op::IntAdd => binary!(|a, b| a.wrapping_add(b)),
            Op::IntSub => binary!(|a, b| a.wrapping_sub(b)),
            // `PTRADD ptr, index, element_size` is `ptr + index * element_size`.
            Op::PtrAdd => {
                let ptr = input(self, 0)?;
                let index = input(self, 1)?;
                let element_size = input(self, 2)?;
                self.write_varnode_u128(&out, ptr.wrapping_add(index.wrapping_mul(element_size)))?;
            }
            // `PTRSUB` is an *addition* (a field offset into a structure), as it
            // is in the `u64` arm; only the name says "sub".
            Op::PtrSub => binary!(|a, b| a.wrapping_add(b)),

            // Carry / signed overflow, judged at the first operand's width.
            Op::LzCount => {
                let size = op.inputs[0].size;
                let bits = size.saturating_mul(8).min(128);
                let a = truncate_u128(input(self, 0)?, size);
                let lz = if a == 0 {
                    bits
                } else {
                    a.leading_zeros() - (128 - bits)
                };
                self.write_varnode_u128(&out, u128::from(lz))?;
            }
            Op::IntCarry => {
                let size = op.inputs[0].size;
                let a = truncate_u128(input(self, 0)?, size);
                let b = truncate_u128(input(self, 1)?, size);
                let carry = match a.checked_add(b) {
                    None => true,
                    Some(sum) => size < 16 && sum > size_max_u128(size),
                };
                self.write_varnode_u128(&out, u128::from(carry))?;
            }
            Op::IntSCarry | Op::IntSBorrow => {
                let size = op.inputs[0].size;
                let a = signed(input(self, 0)?, size);
                let b = signed(input(self, 1)?, size);
                let result = if op.opcode == Op::IntSCarry {
                    a.checked_add(b)
                } else {
                    a.checked_sub(b)
                };
                let bits = size.saturating_mul(8).min(128);
                let overflow = match result {
                    None => true,
                    Some(v) => {
                        bits != 0
                            && bits < 128
                            && (v < -(1i128 << (bits - 1)) || v > (1i128 << (bits - 1)) - 1)
                    }
                };
                self.write_varnode_u128(&out, u128::from(overflow))?;
            }
            Op::IntMult => binary!(|a, b| a.wrapping_mul(b)),
            Op::IntAnd => binary!(|a, b| a & b),
            Op::IntOr => binary!(|a, b| a | b),
            Op::IntXor => binary!(|a, b| a ^ b),

            // Division by zero is answered with zero, matching the `u64` arms.
            // Ghidra raises here; this emulator has nowhere to raise to, and a
            // run that stops at the first `div` of an uninitialised register
            // finds less than one that continues.
            Op::IntDiv => binary!(|a, b| if b == 0 { 0 } else { a.wrapping_div(b) }),
            Op::IntRem => binary!(|a, b| if b == 0 { 0 } else { a.wrapping_rem(b) }),
            Op::IntSDiv => signed_binary!(|a, b| if b == 0 { 0 } else { a.wrapping_div(b) }),
            Op::IntSRem => signed_binary!(|a, b| if b == 0 { 0 } else { a.wrapping_rem(b) }),

            // A shift count at or past the width produces zero, or all sign
            // bits for the arithmetic form. Rust's `<<` panics there, so the
            // check is not optional.
            Op::IntLeft => binary!(|a, b| if b >= 128 { 0 } else { a << b }),
            Op::IntRight => binary!(|a, b| if b >= 128 { 0 } else { a >> b }),
            Op::IntSRight => {
                let a = signed(input(self, 0)?, op.inputs[0].size);
                let b = input(self, 1)?;
                let value = if b >= 128 {
                    if a < 0 { -1i128 } else { 0 }
                } else {
                    a >> b
                };
                self.write_varnode_u128(&out, value as u128)?;
            }

            Op::IntNegate => {
                let a = input(self, 0)?;
                self.write_varnode_u128(&out, !a)?;
            }
            Op::Int2Comp => {
                let a = input(self, 0)?;
                self.write_varnode_u128(&out, (!a).wrapping_add(1))?;
            }

            Op::IntEqual => predicate!(|a, b| a == b),
            Op::IntNotEqual => predicate!(|a, b| a != b),
            Op::IntLess => predicate!(|a, b| a < b),
            Op::IntLessEqual => predicate!(|a, b| a <= b),
            Op::IntSLess => signed_predicate!(|a, b| a < b),
            Op::IntSLessEqual => signed_predicate!(|a, b| a <= b),

            Op::IntZExt => {
                let a = input(self, 0)?;
                self.write_varnode_u128(&out, a)?;
            }
            Op::IntSExt => {
                let a = signed(input(self, 0)?, op.inputs[0].size);
                self.write_varnode_u128(&out, a as u128)?;
            }
            Op::SubPiece => {
                let a = input(self, 0)?;
                let byte_offset = input(self, 1)?;
                let shift = byte_offset.saturating_mul(8);
                let value = if shift >= 128 { 0 } else { a >> shift };
                self.write_varnode_u128(&out, value)?;
            }
            Op::Piece => {
                let hi = input(self, 0)?;
                let lo = input(self, 1)?;
                let lo_bits = u128::from(op.inputs[1].size) * 8;
                let value = if lo_bits >= 128 {
                    lo
                } else {
                    (hi << lo_bits) | truncate_u128(lo, op.inputs[1].size)
                };
                self.write_varnode_u128(&out, value)?;
            }

            // An opcode with no wide implementation: say so rather than
            // dropping it silently.
            other => {
                self.unimplemented = Some(other);
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Every byte of a varnode, least significant first, whatever the
    /// guest's byte order: the form the byte-at-a-time arithmetic below
    /// works in. A big-endian guest keeps its most significant byte first.
    fn read_wide_le(&mut self, vn: &Varnode) -> Result<Vec<u8>> {
        let mut bytes = self.read_varnode_bytes(vn)?;
        if self.state.spaces_layout.big_endian {
            bytes.reverse();
        }
        Ok(bytes)
    }

    /// Store `le` (least significant byte first) into `vn` in the guest's
    /// byte order.
    fn write_wide_le(&mut self, vn: &Varnode, le: &[u8]) -> Result<()> {
        let size = (vn.size as usize).min(le.len());
        if self.state.spaces_layout.big_endian {
            let mut bytes = le[..size].to_vec();
            bytes.reverse();
            self.write_varnode_bytes(vn, &bytes)
        } else {
            self.write_varnode_bytes(vn, &le[..size])
        }
    }

    /// An operation of the extended set, on values of any width. The first
    /// input of a `CALLOTHER` names the operation.
    pub(crate) fn extended(&mut self, extended: ExtendedOp, op: &PcodeOp) -> Result<()> {
        let operands = op.inputs.iter().skip(1);
        let operands: Vec<Vec<u8>> = operands
            .map(|vn| self.read_wide_le(vn))
            .collect::<Result<_>>()?;
        let operands: Vec<&[u8]> = operands.iter().map(Vec::as_slice).collect();
        let Some(out) = &op.output else {
            return Ok(()); // a value nobody asked for
        };
        let value = extended.evaluate(&operands, out.size as usize)?;
        self.write_wide_le(out, &value)
    }

    fn read_shift_count(&mut self, vn: &Varnode) -> Result<Option<usize>> {
        let bytes = self.read_wide_le(vn)?;
        if bytes.iter().skip(8).any(|&b| b != 0) {
            return Ok(None);
        }
        Ok(usize::try_from(le_bytes_to_u64(&bytes)).ok())
    }

    fn write_le_u64_to_wide(&mut self, vn: &Varnode, val: u64) -> Result<()> {
        let mut res = vec![0u8; vn.size as usize];
        let bytes = val.to_le_bytes();
        let take = res.len().min(8);
        res[..take].copy_from_slice(&bytes[..take]);
        self.write_wide_le(vn, &res)
    }

    /// Arbitrary-width little-endian integer evaluation for ops with any
    /// operand wider than 16 bytes (such as 32-byte `PALIGNR` temporaries or
    /// 32/64-byte AVX/SVE extensions and slices).
    pub(crate) fn try_step_wide_bytes(&mut self, op: &PcodeOp) -> Result<bool> {
        use PcodeOpcode as Op;
        use std::cmp::Ordering;
        if !(op.output.is_some()
            && Self::max_varnode_size(op) > 16
            && Self::wide_bytes_opcode(op.opcode))
        {
            return Ok(false);
        }
        let out = op.output.clone().expect("checked above");
        let out_len = out.size as usize;

        match op.opcode {
            Op::IntLeft => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let res = shift_left_bytes(&a, out_len, shift);
                self.write_wide_le(&out, &res)?;
            }
            Op::IntRight => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let res = shift_right_bytes(&a, out_len, shift, 0);
                self.write_wide_le(&out, &res)?;
            }
            Op::IntSRight => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let fill = if a.last().is_some_and(|&b| (b & 0x80) != 0) {
                    0xFF
                } else {
                    0x00
                };
                let res = shift_right_bytes(&a, out_len, shift, fill);
                self.write_wide_le(&out, &res)?;
            }
            Op::IntAnd | Op::IntOr | Op::IntXor => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let res: Vec<u8> = (0..out_len)
                    .map(|i| {
                        let x = a.get(i).copied().unwrap_or(0);
                        let y = b.get(i).copied().unwrap_or(0);
                        match op.opcode {
                            Op::IntAnd => x & y,
                            Op::IntOr => x | y,
                            Op::IntXor => x ^ y,
                            _ => unreachable!(),
                        }
                    })
                    .collect();
                self.write_wide_le(&out, &res)?;
            }
            Op::IntNegate => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let res: Vec<u8> = (0..out_len)
                    .map(|i| !a.get(i).copied().unwrap_or(0))
                    .collect();
                self.write_wide_le(&out, &res)?;
            }
            Op::IntZExt => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let mut res = vec![0u8; out_len];
                let take = a.len().min(out_len);
                res[..take].copy_from_slice(&a[..take]);
                self.write_wide_le(&out, &res)?;
            }
            Op::IntSExt => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let fill = if a.last().is_some_and(|&b| (b & 0x80) != 0) {
                    0xFF
                } else {
                    0x00
                };
                let mut res = vec![fill; out_len];
                let take = a.len().min(out_len);
                res[..take].copy_from_slice(&a[..take]);
                self.write_wide_le(&out, &res)?;
            }
            Op::SubPiece => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let byte_offset = self.read_shift_count(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                if let Some(off) = byte_offset
                    && off < a.len()
                {
                    let take = (a.len() - off).min(out_len);
                    res[..take].copy_from_slice(&a[off..off + take]);
                }
                self.write_wide_le(&out, &res)?;
            }
            Op::Piece => {
                let hi = self.read_wide_le(&op.inputs[0])?;
                let lo = self.read_wide_le(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                let lo_take = lo.len().min(out_len);
                res[..lo_take].copy_from_slice(&lo[..lo_take]);
                if lo.len() < out_len {
                    let hi_take = hi.len().min(out_len - lo.len());
                    res[lo.len()..lo.len() + hi_take].copy_from_slice(&hi[..hi_take]);
                }
                self.write_wide_le(&out, &res)?;
            }
            Op::IntAdd => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                let mut carry = 0u16;
                for (i, slot) in res.iter_mut().enumerate() {
                    let av = u16::from(a.get(i).copied().unwrap_or(0));
                    let bv = u16::from(b.get(i).copied().unwrap_or(0));
                    let sum = av + bv + carry;
                    *slot = sum as u8;
                    carry = sum >> 8;
                }
                self.write_wide_le(&out, &res)?;
            }
            Op::IntSub => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                let mut borrow = 0i16;
                for (i, slot) in res.iter_mut().enumerate() {
                    let av = i16::from(a.get(i).copied().unwrap_or(0));
                    let bv = i16::from(b.get(i).copied().unwrap_or(0));
                    let diff = av - bv - borrow;
                    if diff < 0 {
                        *slot = (diff + 256) as u8;
                        borrow = 1;
                    } else {
                        *slot = diff as u8;
                        borrow = 0;
                    }
                }
                self.write_wide_le(&out, &res)?;
            }
            Op::Int2Comp => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let mut res = vec![0u8; out_len];
                let mut carry = 1u16;
                for (i, slot) in res.iter_mut().enumerate() {
                    let av = u16::from(!a.get(i).copied().unwrap_or(0));
                    let sum = av + carry;
                    *slot = sum as u8;
                    carry = sum >> 8;
                }
                self.write_wide_le(&out, &res)?;
            }
            Op::IntEqual
            | Op::IntNotEqual
            | Op::IntLess
            | Op::IntLessEqual
            | Op::IntSLess
            | Op::IntSLessEqual => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let signed = matches!(op.opcode, Op::IntSLess | Op::IntSLessEqual);
                let ord = cmp_le_bytes(&a, &b, signed);
                let pred = match op.opcode {
                    Op::IntEqual => ord == Ordering::Equal,
                    Op::IntNotEqual => ord != Ordering::Equal,
                    Op::IntLess | Op::IntSLess => ord == Ordering::Less,
                    Op::IntLessEqual | Op::IntSLessEqual => ord != Ordering::Greater,
                    _ => unreachable!(),
                };
                self.write_le_u64_to_wide(&out, u64::from(pred))?;
            }
            Op::PopCount => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let ones: u64 = a.iter().map(|b| u64::from(b.count_ones())).sum();
                self.write_le_u64_to_wide(&out, ones)?;
            }
            Op::LzCount => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let mut lz = 0u64;
                for &b in a.iter().rev() {
                    if b == 0 {
                        lz += 8;
                    } else {
                        lz += u64::from(b.leading_zeros());
                        break;
                    }
                }
                self.write_le_u64_to_wide(&out, lz)?;
            }
            Op::IntMult => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let res = mul_le_bytes(&a, &b, out_len);
                self.write_wide_le(&out, &res)?;
            }
            // Division by zero gives 0, as on the `u64` path.
            Op::IntDiv | Op::IntRem | Op::IntSDiv | Op::IntSRem => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let signed = matches!(op.opcode, Op::IntSDiv | Op::IntSRem);
                let quotient = matches!(op.opcode, Op::IntDiv | Op::IntSDiv);
                let res = divide_le_bytes(&a, &b, out_len, signed, quotient);
                self.write_wide_le(&out, &res)?;
            }
            Op::IntCarry | Op::IntSCarry | Op::IntSBorrow => {
                let a = self.read_wide_le(&op.inputs[0])?;
                let b = self.read_wide_le(&op.inputs[1])?;
                let flag = overflow_le_bytes(&a, &b, op.opcode);
                self.write_le_u64_to_wide(&out, u64::from(flag))?;
            }
            other => {
                self.unimplemented = Some(other);
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn write_varnode_u64(&mut self, vn: &Varnode, val: u64) -> Result<()> {
        // Clamp to 8 bytes — SIMD varnodes (XMM = 16B, YMM = 32B) are wider
        // than u64. The value goes into the varnode's low eight bytes, which
        // on a big-endian guest are its last eight.
        let size = (vn.size as usize).min(8);
        let big_endian = self.state.spaces_layout.big_endian;
        let bytes = crate::pcode::state::encode_u64(val, size, big_endian);
        let offset = if big_endian {
            // The skipped high bytes first: the varnode's own end can be 2^64.
            vn.offset + (u64::from(vn.size) - size as u64)
        } else {
            vn.offset
        };
        self.state.write_space(vn.space_id, offset, &bytes[..size])
    }

    fn read_varnode_shadow(&mut self, vn: &Varnode) -> Option<u32> {
        if vn.is_constant || !self.track_shadow {
            return None;
        }
        // Just check the first byte for taint to keep it simple for now
        self.state.get_shadow_memory(vn.space_id, vn.offset)
    }

    fn write_varnode_shadow(&mut self, vn: &Varnode, node: u32) {
        if vn.is_constant || !self.track_shadow {
            return;
        }
        for i in 0..vn.size as u64 {
            self.state
                .set_shadow_memory(vn.space_id, vn.offset + i, node);
        }
    }

    /// Read a float varnode as raw bits (2, 4, 8 or 10 bytes).
    ///
    /// A constant is the raw bits of a float of the varnode's size: a two- or
    /// four-byte one is a half- or single-precision value, not the low bits of
    /// a double (which reads as zero or a subnormal).
    fn read_float_bits(&mut self, vn: &Varnode) -> Result<u128> {
        if vn.is_constant {
            let raw = vn.constant_val as u64;
            return Ok(u128::from(match vn.size {
                0..=7 => raw & ((1u64 << (vn.size * 8)) - 1),
                _ => raw,
            }));
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        // Guest memory holds the float in the target's byte order; the bits
        // are handled as a little-endian integer from here on.
        let mut bytes = [0u8; 16];
        let n = data.len().min(16);
        bytes[..n].copy_from_slice(&data[..n]);
        if self.state.spaces_layout.big_endian {
            bytes[..n].reverse();
        }
        Ok(u128::from_le_bytes(bytes))
    }

    pub(crate) fn write_float_bits(&mut self, vn: &Varnode, bits: u128) -> Result<()> {
        let n = (vn.size as usize).min(16);
        let mut bytes = bits.to_le_bytes();
        if self.state.spaces_layout.big_endian {
            bytes[..n].reverse();
        }
        self.state.write_space(vn.space_id, vn.offset, &bytes[..n])
    }

    // ── Main dispatch ─────────────────────────────────────────────────────────

    /// Evaluates a single P-Code operation against the current machine state.
    pub fn step(&mut self, op: &PcodeOp) -> Result<StepResult> {
        // Anything with a varnode wider than eight bytes goes through the wide
        // path first (`u128` up to 16 bytes, byte slices beyond that).
        if self.try_step_wide(op)? {
            return Ok(StepResult::Next);
        }
        self.step_narrow(op)
    }

    /// Whether [`Self::step`] may hand `op` to the wide path: it has an output
    /// and a varnode wider than eight bytes. For any other op,
    /// [`Self::step_narrow`] is the same evaluation.
    pub fn may_step_wide(op: &PcodeOp) -> bool {
        op.output.is_some() && Self::max_varnode_size(op) > 8
    }

    /// [`Self::step`] for an op [`Self::may_step_wide`] rejects. The
    /// interpreter decides that once per cached op instead of once per run.
    pub fn step_narrow(&mut self, op: &PcodeOp) -> Result<StepResult> {
        // Integer and boolean value ops: one definition, `int_value_op`,
        // shared with the interpreter's compact path.
        if op.opcode != PcodeOpcode::IntAdd
            && is_int_value_op(op.opcode)
            && let Some(out) = op.output.as_ref()
            && (1..=2).contains(&op.inputs.len())
        {
            let a = self.read_varnode_u64(&op.inputs[0])?;
            let (b, b_size) = match op.inputs.get(1) {
                Some(vn) => (self.read_varnode_u64(vn)?, vn.size),
                None => (0, 0),
            };
            let value =
                int_value_op(op.opcode, a, op.inputs[0].size, b, b_size).expect("is_int_value_op");
            self.write_varnode_u64(out, value)?;
            return Ok(StepResult::Next);
        }
        match op.opcode {
            // ── Memory ───────────────────────────────────────────────────────
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                let out = op.output.as_ref().expect("COPY must have output");
                let node = self.read_varnode_shadow(&op.inputs[0]);
                if Self::is_wide(out) || Self::is_wide(&op.inputs[0]) {
                    let mut data = self.read_varnode_bytes(&op.inputs[0])?;
                    data.resize(out.size as usize, 0);
                    self.write_varnode_bytes(out, &data)?;
                } else {
                    let val = self.read_varnode_u64(&op.inputs[0])?;
                    self.write_varnode_u64(out, val)?;
                }
                // After the concrete bytes: storing them clears the shadow of
                // the bytes it overwrites, so a shadow set first is wiped.
                if let Some(id) = node {
                    self.write_varnode_shadow(out, id);
                }
            }

            PcodeOpcode::Load => {
                let space_id = op.inputs[0].constant_val as u64;
                if space_id == self.state.spaces_layout.const_space {
                    // SLEIGH's dynamic `*[const]:N ptr` (Alpha `lda`, PPC
                    // `rldic`/`rldimi`, ...) is the pointer value itself. The
                    // lifter owns that rule and lowers it to a COPY / ZEXT /
                    // SUBPIECE, so every consumer reads the same p-code. A LOAD
                    // from the const space reaching here broke that contract,
                    // and the constant space has no storage to read.
                    anyhow::bail!(
                        "LOAD from the const space at 0x{:x}: the lifter lowers `*[const]` dereferences",
                        op.address
                    );
                }
                let addr_node = self.read_varnode_shadow(&op.inputs[1]);
                let out = op.output.as_ref().expect("LOAD must have output");

                // The concrete access happens whatever the shadow says: this
                // is concolic execution, and a symbolic pointer still has a
                // concrete value. It used to load zero instead.
                let addr = self.read_varnode_u64(&op.inputs[1])?;
                // Eight bytes or less into a stack buffer: `read_space`
                // allocates, and this is every guest load.
                let mut small = [0u8; 8];
                let wide;
                let raw: &[u8] = if out.size as usize <= small.len() {
                    let raw = &mut small[..out.size as usize];
                    self.state.read_into(space_id, addr, raw)?;
                    raw
                } else {
                    wide = self.state.read_space(space_id, addr, out.size as usize)?;
                    &wide
                };
                let node = if !self.track_shadow {
                    None
                } else if let Some(ptr_node) = addr_node {
                    // Symbolic pointer: the angr-style mixin.
                    Some(
                        crate::pcode::memory_mixin::MemoryMixin::handle_symbolic_read(
                            self.state,
                            self.solver,
                            space_id,
                            ptr_node,
                            out.size,
                        )?,
                    )
                } else {
                    self.state.get_shadow_memory(space_id, addr)
                };
                self.state.write_space(out.space_id, out.offset, raw)?;
                // After the concrete bytes, which clear the shadow they cover.
                if let Some(id) = node {
                    self.write_varnode_shadow(out, id);
                }
            }

            PcodeOpcode::Store => {
                let space_id = op.inputs[0].constant_val as u64;
                let ptr_node = self.read_varnode_shadow(&op.inputs[1]);
                let val_node = self.read_varnode_shadow(&op.inputs[2]);

                // The concrete store happens whatever the shadow says: a
                // symbolic pointer still has a concrete value, and skipping
                // the store left the destination holding its old bytes.
                // Before the shadow, since a concrete write clears it.
                let addr = self.read_varnode_u64(&op.inputs[1])?;
                // The same bytes `read_varnode_bytes` gives, without its
                // allocation when there are eight or fewer.
                let value = &op.inputs[2];
                let small;
                let wide;
                let bytes: &[u8] = if value.size as usize <= 8 {
                    // In the guest's byte order: `read_varnode_u64` decoded
                    // them in it, so this gives back the bytes it read.
                    small = crate::pcode::state::encode_u64(
                        self.read_varnode_u64(value)?,
                        value.size as usize,
                        self.state.spaces_layout.big_endian,
                    );
                    &small[..value.size as usize]
                } else {
                    wide = self.read_varnode_bytes(value)?;
                    &wide
                };
                self.state.write_space(space_id, addr, bytes)?;

                if let (Some(p_node), Some(v_node)) = (ptr_node, val_node) {
                    // Symbolic pointer AND symbolic value
                    crate::pcode::memory_mixin::MemoryMixin::handle_symbolic_write(
                        self.state,
                        self.solver,
                        space_id,
                        p_node,
                        v_node,
                        op.inputs[2].size,
                    )?;
                } else if let Some(p_node) = ptr_node {
                    // Symbolic pointer, concrete value
                    let val = self.read_varnode_u64(&op.inputs[2])?;
                    let v_node = self
                        .solver
                        .register_node(fission_solver::SymExpr::new_const(
                            val,
                            crate::bit_width_from_byte_size(op.inputs[2].size),
                        ));
                    crate::pcode::memory_mixin::MemoryMixin::handle_symbolic_write(
                        self.state,
                        self.solver,
                        space_id,
                        p_node,
                        v_node,
                        op.inputs[2].size,
                    )?;
                } else {
                    // Concrete pointer. The store above wrote every byte, not
                    // eight: a `movaps %xmm0, (%rax)` stores sixteen, and
                    // storing only the low half left the other eight holding
                    // whatever was at the destination -- which is how a
                    // `va_copy` produced a `va_list` with its fields in the
                    // wrong places, three thousand instructions before
                    // anything noticed.
                    if let Some(id) = val_node {
                        for i in 0..op.inputs[2].size as u64 {
                            self.state.set_shadow_memory(space_id, addr + i, id);
                        }
                    }
                }
            }

            // ── Integer arithmetic ────────────────────────────────────────────
            // The other integer and boolean value ops are `int_value_op`'s,
            // dispatched above.
            PcodeOpcode::IntAdd => {
                let (a, b, out) = self.int_binary(&op)?;
                let mut sum_shadow = None;
                let a_node = self.read_varnode_shadow(&op.inputs[0]);
                let b_node = self.read_varnode_shadow(&op.inputs[1]);
                if a_node.is_some() || b_node.is_some() {
                    use fission_solver::SymExpr;
                    let a_expr = a_node
                        .and_then(|id| self.solver.nodes().get(&id).cloned())
                        .unwrap_or_else(|| {
                            SymExpr::new_const(
                                a,
                                crate::bit_width_from_byte_size(op.inputs[0].size),
                            )
                        });
                    let b_expr = b_node
                        .and_then(|id| self.solver.nodes().get(&id).cloned())
                        .unwrap_or_else(|| {
                            SymExpr::new_const(
                                b,
                                crate::bit_width_from_byte_size(op.inputs[1].size),
                            )
                        });
                    let new_expr = SymExpr::new_add(a_expr, b_expr);
                    let new_id = self.solver.register_node(new_expr);
                    sum_shadow = Some(new_id);
                }
                let sum = int_value_op(PcodeOpcode::IntAdd, a, op.inputs[0].size, b, 0)
                    .expect("IntAdd is a value op");
                self.write_varnode_u64(out, sum)?;
                // After the concrete sum, which clears the shadow it overwrites.
                if let Some(id) = sum_shadow {
                    self.write_varnode_shadow(out, id);
                }
            }
            PcodeOpcode::IntDiv => {
                let (a, b, out) = self.int_binary(&op)?;
                if b == 0 {
                    tracing::warn!("INT_DIV by zero");
                    self.write_varnode_u64(out, 0)?;
                } else {
                    self.write_varnode_u64(out, a.wrapping_div(b))?;
                }
            }
            PcodeOpcode::IntSDiv => {
                let a_raw = self.read_varnode_u64(&op.inputs[0])?;
                let b_raw = self.read_varnode_u64(&op.inputs[1])?;
                let out = op.output.as_ref().expect("INT_SDIV must have output");
                let sz = op.inputs[0].size;
                let a = sign_extend(a_raw, sz);
                let b = sign_extend(b_raw, sz);
                if b == 0 {
                    tracing::warn!("INT_SDIV by zero");
                    self.write_varnode_u64(out, 0)?;
                } else {
                    self.write_varnode_u64(out, a.wrapping_div(b) as u64)?;
                }
            }
            PcodeOpcode::IntRem => {
                let (a, b, out) = self.int_binary(&op)?;
                if b == 0 {
                    tracing::warn!("INT_REM by zero");
                    self.write_varnode_u64(out, 0)?;
                } else {
                    self.write_varnode_u64(out, a.wrapping_rem(b))?;
                }
            }
            PcodeOpcode::IntSRem => {
                let a_raw = self.read_varnode_u64(&op.inputs[0])?;
                let b_raw = self.read_varnode_u64(&op.inputs[1])?;
                let out = op.output.as_ref().expect("INT_SREM must have output");
                let sz = op.inputs[0].size;
                let a = sign_extend(a_raw, sz);
                let b = sign_extend(b_raw, sz);
                if b == 0 {
                    tracing::warn!("INT_SREM by zero");
                    self.write_varnode_u64(out, 0)?;
                } else {
                    self.write_varnode_u64(out, a.wrapping_rem(b) as u64)?;
                }
            }

            // ── Bit fields ───────────────────────────────────────────────────
            // EXTRACT: `size` bits of input[0] starting at bit `input[1]`.
            // The result is masked to the output varnode's width, not the
            // input's.
            PcodeOpcode::Extract => {
                let val = self.read_varnode_u64(&op.inputs[0])?;
                let pos = if op.inputs.len() > 1 {
                    self.read_varnode_u64(&op.inputs[1])?
                } else {
                    0
                };
                let out = op.output.as_ref().expect("EXTRACT must have output");
                let shifted = if pos >= 64 { 0 } else { val >> pos };
                let res = shifted & size_mask_u64(out.size);
                self.write_varnode_u64(out, res)?;
            }
            // INSERT: input[1]'s low `input[3]` bits placed into input[0] at
            // bit `input[2]`.
            PcodeOpcode::Insert => {
                let dest = self.read_varnode_u64(&op.inputs[0])?;
                let src = self.read_varnode_u64(&op.inputs[1])?;
                let pos = if op.inputs.len() > 2 {
                    self.read_varnode_u64(&op.inputs[2])? as u32
                } else {
                    0
                };
                let nbits = if op.inputs.len() > 3 {
                    self.read_varnode_u64(&op.inputs[3])? as u32
                } else {
                    (op.inputs[1].size * 8).min(64)
                }
                .min(64);
                let out = op.output.as_ref().expect("INSERT must have output");
                let mask = if nbits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << nbits) - 1
                };
                // A position at or past 64 inserts nothing; `wrapping_shl`
                // took it modulo 64 and overwrote the low bits.
                let res = match (mask.checked_shl(pos), (src & mask).checked_shl(pos)) {
                    (Some(field), Some(value)) if pos < 64 => (dest & !field) | value,
                    _ => dest,
                };
                self.write_varnode_u64(out, res)?;
            }

            // ── Float arithmetic, comparison and conversion ───────────────────
            // Every float op is computed by `float_ops` over raw bits; no host
            // float instruction runs for guest values (#1930).
            PcodeOpcode::FloatAdd => self.eval_float_binop(op, FloatBinOp::Add)?,
            PcodeOpcode::FloatSub => self.eval_float_binop(op, FloatBinOp::Sub)?,
            PcodeOpcode::FloatMult => self.eval_float_binop(op, FloatBinOp::Mul)?,
            PcodeOpcode::FloatDiv => self.eval_float_binop(op, FloatBinOp::Div)?,
            PcodeOpcode::FloatEqual => self.eval_float_binop(op, FloatBinOp::Equal)?,
            PcodeOpcode::FloatNotEqual => self.eval_float_binop(op, FloatBinOp::NotEqual)?,
            PcodeOpcode::FloatLess => self.eval_float_binop(op, FloatBinOp::Less)?,
            PcodeOpcode::FloatLessEqual => self.eval_float_binop(op, FloatBinOp::LessEqual)?,
            PcodeOpcode::FloatNeg => self.eval_float_unop(op, FloatUnOp::Neg)?,
            PcodeOpcode::FloatAbs => self.eval_float_unop(op, FloatUnOp::Abs)?,
            PcodeOpcode::FloatSqrt => self.eval_float_unop(op, FloatUnOp::Sqrt)?,
            PcodeOpcode::FloatCeil => self.eval_float_unop(op, FloatUnOp::Ceil)?,
            PcodeOpcode::FloatFloor => self.eval_float_unop(op, FloatUnOp::Floor)?,
            PcodeOpcode::FloatRound => self.eval_float_unop(op, FloatUnOp::Round)?,
            PcodeOpcode::FloatNan => self.eval_float_unop(op, FloatUnOp::Nan)?,
            PcodeOpcode::FloatInt2Float => self.eval_float_unop(op, FloatUnOp::Int2Float)?,
            // Precision conversion (e.g. f32 -> f64 or the reverse).
            PcodeOpcode::FloatFloat2Float => self.eval_float_unop(op, FloatUnOp::Float2Float)?,
            // Float -> signed integer, truncating toward zero.
            PcodeOpcode::FloatTrunc => self.eval_float_unop(op, FloatUnOp::Trunc)?,

            // ── Control flow ──────────────────────────────────────────────────
            PcodeOpcode::Branch => {
                let dest = &op.inputs[0];
                if dest.space_id == 0 || dest.is_constant {
                    return Ok(StepResult::BranchRel(branch_target_index(dest)));
                }
                return Ok(StepResult::Branch(dest.offset));
            }
            PcodeOpcode::CBranch => {
                let dest = &op.inputs[0];
                let condition = self.read_varnode_u64(&op.inputs[1])?;
                let condition_val = condition != 0;
                // Capture tainted condition for symbolic execution
                let condition_node = self.read_varnode_shadow(&op.inputs[1]);
                let is_rel = dest.space_id == 0 || dest.is_constant;
                return Ok(StepResult::CBranch {
                    condition_val,
                    condition_node,
                    true_rel_idx: if is_rel {
                        Some(branch_target_index(dest))
                    } else {
                        None
                    },
                    true_addr: if !is_rel { Some(dest.offset) } else { None },
                });
            }
            PcodeOpcode::Call => {
                let dest = &op.inputs[0];
                // Call always branches to an external address
                return Ok(StepResult::Branch(dest.offset));
            }
            PcodeOpcode::CallInd | PcodeOpcode::BranchInd => {
                let target = self.read_varnode_u64(&op.inputs[0])?;
                return Ok(StepResult::Branch(
                    target.wrapping_mul(self.indirect_target_scale),
                ));
            }
            PcodeOpcode::Return => {
                let target = self.read_varnode_u64(&op.inputs[0])?;
                return Ok(StepResult::Branch(
                    target.wrapping_mul(self.indirect_target_scale),
                ));
            }

            // ── Pointer arithmetic ────────────────────────────────────────────
            PcodeOpcode::PtrAdd => {
                let ptr = self.read_varnode_u64(&op.inputs[0])?;
                let offset = self.read_varnode_u64(&op.inputs[1])?;
                let multiplier = self.read_varnode_u64(&op.inputs[2])?;
                let out = op.output.as_ref().expect("PTRADD must have output");
                self.write_varnode_u64(out, ptr.wrapping_add(offset.wrapping_mul(multiplier)))?;
            }
            PcodeOpcode::PtrSub => {
                let ptr = self.read_varnode_u64(&op.inputs[0])?;
                let offset = self.read_varnode_u64(&op.inputs[1])?;
                let out = op.output.as_ref().expect("PTRSUB must have output");
                self.write_varnode_u64(out, ptr.wrapping_add(offset))?;
            }

            // ── SSA / type / special ──────────────────────────────────────────
            PcodeOpcode::MultiEqual => {
                // SSA phi node — pick the first non-zero input or the first input.
                let val = self.read_varnode_u64(&op.inputs[0])?;
                let out = op.output.as_ref().expect("MULTIEQUAL must have output");
                self.write_varnode_u64(out, val)?;
            }
            PcodeOpcode::Indirect => {
                // SSA indirect — if there is an output, copy input 0.
                if let Some(out) = &op.output {
                    let val = self.read_varnode_u64(&op.inputs[0])?;
                    let out = out.clone();
                    self.write_varnode_u64(&out, val)?;
                }
            }
            PcodeOpcode::SegmentOp => {
                // Segment base + offset — treat as plain add.
                if op.inputs.len() >= 2 {
                    let base = self.read_varnode_u64(&op.inputs[0])?;
                    let offset = self.read_varnode_u64(&op.inputs[1])?;
                    if let Some(out) = &op.output {
                        let out = out.clone();
                        self.write_varnode_u64(&out, base.wrapping_add(offset))?;
                    }
                }
            }
            PcodeOpcode::CPoolRef => {
                // `out = cpool(ref, token, TAG)` (ADR 0030). With a constant
                // `ref` the answer is the declared pool entry, returned as its
                // opaque nonzero handle (never an address, never a fabricated
                // `0`). With a runtime `ref` the value depends on the run, and
                // an entry the pool does not hold has no value; both are left
                // unwritten and counted, so a run that went through one says
                // so rather than carrying a made-up number.
                let handle = self.cpool_handle(op)?;
                match (handle, op.output.as_ref()) {
                    (Some(handle), Some(out)) if handle <= size_mask_u64(out.size) => {
                        let out = out.clone();
                        self.write_varnode_u64(&out, handle)?;
                    }
                    _ => {
                        tracing::debug!("CPOOLREF left unresolved");
                        self.unimplemented = Some(op.opcode);
                    }
                }
            }
            PcodeOpcode::New => {
                // Heap allocation op (JVM/CLR) — return a fixed dummy address.
                tracing::warn!("NEW not supported; returning dummy heap 0x60000000");
                self.unimplemented = Some(op.opcode);
                if let Some(out) = &op.output {
                    let out = out.clone();
                    self.write_varnode_u64(&out, 0x60000000)?;
                }
            }
            PcodeOpcode::CallOther => {
                // inputs[0] is a constant varnode holding the userop index.
                // inputs[1..] are the actual arguments.
                let userop_id = if let Some(vn) = op.inputs.first() {
                    if vn.is_constant {
                        vn.constant_val as u32
                    } else {
                        vn.offset as u32
                    }
                } else {
                    0
                };
                let mut input_vals = Vec::with_capacity(op.inputs.len().saturating_sub(1));
                for vn in op.inputs.iter().skip(1) {
                    let v = self.read_varnode_u64(vn).unwrap_or(0);
                    input_vals.push(v);
                }
                let output_size = op.output.as_ref().map(|o| o.size).unwrap_or(0);
                return Ok(StepResult::CallOther {
                    userop_id,
                    input_vals,
                    output_size,
                });
            }

            _ => {
                tracing::warn!("Unimplemented P-Code opcode: {:?}", op.opcode);
                self.unimplemented = Some(op.opcode);
            }
        }
        Ok(StepResult::Next)
    }

    /// The handle `op` (a `CPOOLREF`) resolves to, or `None` when the pool
    /// does not answer it.
    fn cpool_handle(&mut self, op: &PcodeOp) -> Result<Option<u64>> {
        use fission_loader::loader::cpool::{CpoolOutcome, resolve_cpool};
        let Some(ctx) = self.cpool else {
            return Ok(None);
        };
        let [reference, token, tag] = op.inputs.as_slice() else {
            return Ok(None);
        };
        let (reference, token, tag) = (
            self.read_varnode_u64(reference)?,
            self.read_varnode_u64(token)?,
            self.read_varnode_u64(tag)?,
        );
        Ok(
            match resolve_cpool(ctx.language_id, ctx.records, reference, token, tag) {
                CpoolOutcome::Entry { handle, .. } => Some(handle),
                CpoolOutcome::RuntimeDependent { .. } | CpoolOutcome::Unresolved(_) => None,
            },
        )
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Read two binary inputs + output varnode reference.
    fn int_binary<'b>(&mut self, op: &'b PcodeOp) -> Result<(u64, u64, &'b Varnode)> {
        let a = self.read_varnode_u64(&op.inputs[0])?;
        let b = self.read_varnode_u64(&op.inputs[1])?;
        let out = op.output.as_ref().expect("Binary op must have output");
        Ok((a, b, out))
    }

    fn eval_float_binop(&mut self, op: &PcodeOp, fop: FloatBinOp) -> Result<()> {
        let out = op
            .output
            .as_ref()
            .expect("Float binary op must have output");
        self.refuse_unmodelled_float_arithmetic(op.opcode)?;
        let a = self.read_float_bits(&op.inputs[0])?;
        let b = self.read_float_bits(&op.inputs[1])?;
        if matches!(
            fop,
            FloatBinOp::Add | FloatBinOp::Sub | FloatBinOp::Mul | FloatBinOp::Div
        ) {
            self.refuse_an_unverified_nan_propagation(
                op.opcode,
                &[(op.inputs[0].size, a), (op.inputs[1].size, b)],
            )?;
        }
        let result = if let Some(env) = self.fp_environment {
            let fmt = Format::from_size(out.size).expect("validated FP format");
            let mut ctx = env.context();
            let (a_in, b_in) = (a, b);
            let (a, b) = (
                env.flush_input(op.inputs[0].size, a),
                env.flush_input(op.inputs[1].size, b),
            );
            if env.registers == FpRegisters::X87Arithmetic {
                anyhow::ensure!(
                    is_x87_modelled(a) && is_x87_modelled(b),
                    "x87 arithmetic of a denormal or unsupported operand not implemented"
                );
            }
            let x87_nan = (env.registers == FpRegisters::X87Arithmetic)
                .then(|| softfloat::x87_propagated_nan(a, b, &mut ctx))
                .flatten();
            let mut bits = x87_nan.or_else(|| {
                softfloat::binop_with_context(
                    fop,
                    fmt,
                    self.nan_policy,
                    self.default_nan,
                    a,
                    b,
                    &mut ctx,
                )
            });
            if env.registers == FpRegisters::X87Arithmetic {
                let result = bits.ok_or_else(|| anyhow::anyhow!("unsupported x87 arithmetic"))?;
                self.fp_status = Some(x87_arithmetic_status(env, &ctx, result)?);
            } else {
                if let Some(res) = bits {
                    bits = Some(env.flush_result(out.size, res, &mut ctx.flags)?);
                }
                self.fp_status = Some(env.finish(
                    ctx.flags,
                    env.raises_denormal_operand(out.size, a_in)
                        || env.raises_denormal_operand(out.size, b_in),
                )?);
            }
            bits
        } else {
            float_binop_bits(
                fop,
                out.size,
                op.inputs[0].size,
                op.inputs[1].size,
                self.nan_policy,
                self.default_nan,
                a,
                b,
            )
        };
        let Some(res) = result else {
            anyhow::bail!(
                "{:?}: no float format for sizes {}, {} -> {}; not computed",
                op.opcode,
                op.inputs[0].size,
                op.inputs[1].size,
                out.size
            );
        };
        if matches!(
            fop,
            FloatBinOp::Add | FloatBinOp::Sub | FloatBinOp::Mul | FloatBinOp::Div
        ) {
            self.refuse_an_unverified_default_nan(
                op.opcode,
                out.size,
                res,
                &[(op.inputs[0].size, a), (op.inputs[1].size, b)],
            )?;
        }
        let res = self.canonical_nan(out.size, res);
        self.write_float_bits(out, res)
    }

    /// Under [`crate::arch::NanPolicy::Canonical`] a computed NaN, whatever
    /// its operands, is the canonical NaN.
    fn canonical_nan(&self, size: u32, bits: u128) -> u128 {
        use crate::softfloat::{Format, is_nan};
        match Format::from_size(size) {
            Some(fmt)
                if self.nan_policy == crate::arch::NanPolicy::Canonical && is_nan(fmt, bits) =>
            {
                softfloat::default_nan(fmt, crate::arch::DefaultNan::Positive)
            }
            _ => bits,
        }
    }

    /// `fused_multiply_add(a, b, c)`: `a * b + c` (`fused_multiply_sub`:
    /// `a * b - c`) rounded once, to the output's format, refused where this architecture's NaN rules are
    /// unchecked. `op` is the `CALLOTHER`, whose first input is the userop.
    pub(crate) fn fused_multiply_add(&mut self, op: &PcodeOp, subtract: bool) -> Result<u128> {
        let ([_, a, b, c], Some(out)) = (op.inputs.as_slice(), op.output.as_ref()) else {
            anyhow::bail!("fused_multiply_add takes three operands and has a result");
        };
        self.refuse_unmodelled_float_arithmetic(op.opcode)?;
        let mut inputs = [(0, 0); 3];
        for (slot, vn) in inputs.iter_mut().zip([a, b, c]) {
            *slot = (vn.size, self.read_float_bits(vn)?);
        }
        self.refuse_an_unverified_nan_propagation(op.opcode, &inputs)?;
        let same = inputs.iter().all(|&(size, _)| size == a.size);
        let formats = Format::from_size(a.size).zip(Format::from_size(out.size));
        // A NaN addend propagates with its own sign (Power ISA 4.6.6.2).
        if let Some((src, _)) = formats
            && subtract
            && !softfloat::is_nan(src, inputs[2].1)
        {
            inputs[2].1 ^= 1 << (c.size * 8 - 1);
        }
        let res = formats
            .filter(|_| same)
            .and_then(|(src, dst)| {
                let nans = (self.nan_policy, self.default_nan);
                if self.arm32_nan_order
                    && src == dst
                    && let Some(nan) =
                        softfloat::arm_fused_nan(src, self.default_nan, inputs.map(|i| i.1))
                {
                    return Some(nan);
                }
                let mut ctx = self
                    .fp_environment
                    .map(FpEnvironment::context)
                    .unwrap_or_default();
                softfloat::fused_multiply_add_with_context(
                    src,
                    dst,
                    nans,
                    inputs.map(|i| i.1),
                    &mut ctx,
                )
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "fused_multiply_add: no float format for {inputs:?} -> {}",
                    out.size
                )
            })?;
        self.refuse_an_unverified_default_nan(op.opcode, out.size, res, &inputs)?;
        Ok(res)
    }

    /// `roundeven(x)` and `round_to_integral(x, mode)`: `x` rounded to an
    /// integral value of its format, a NaN quieted. Mode 0 is nearest even,
    /// 1 zero, 2 up, 3 down: the MIPS, LoongArch and Power ISA encoding.
    pub(crate) fn round_to_integral(&mut self, op: &PcodeOp) -> Result<u128> {
        let (x, mode) = match op.inputs.as_slice() {
            [_, x] => (x, 0),
            [_, x, mode] => (x, self.read_varnode_u64(mode)?),
            _ => anyhow::bail!("rounding to integral takes a value and at most a mode"),
        };
        self.refuse_unmodelled_float_arithmetic(op.opcode)?;
        let mode = match mode {
            0 => IntegralRound::NearestEven,
            1 => IntegralRound::Truncate,
            2 => IntegralRound::Ceil,
            3 => IntegralRound::Floor,
            _ => anyhow::bail!("round_to_integral: no rounding mode {mode}"),
        };
        let same = op.output.as_ref().is_some_and(|out| out.size == x.size);
        let fmt = Format::from_size(x.size)
            .filter(|_| same)
            .ok_or_else(|| anyhow::anyhow!("rounding to integral: no float format for {op:?}"))?;
        let bits = self.read_float_bits(x)?;
        Ok(softfloat::round_integral(fmt, mode, bits))
    }

    fn eval_float_unop(&mut self, op: &PcodeOp, fop: FloatUnOp) -> Result<()> {
        let out = op.output.as_ref().expect("Float unary op must have output");
        self.refuse_unmodelled_float_arithmetic(op.opcode)?;
        let a = self.read_float_bits(&op.inputs[0])?;
        if matches!(
            fop,
            FloatUnOp::Sqrt
                | FloatUnOp::Ceil
                | FloatUnOp::Floor
                | FloatUnOp::Round
                | FloatUnOp::Float2Float
        ) {
            self.refuse_an_unverified_nan_propagation(op.opcode, &[(op.inputs[0].size, a)])?;
        }
        if let Some(env) = self.fp_environment
            && let Some(kind) = env.integral
        {
            let bits = self.x87_integral_step(env, kind, a, out.size)?;
            return self.write_float_bits(out, bits);
        }
        let result = if let Some(env) = self.fp_environment {
            let fmt = Format::from_size(out.size).expect("validated FP format");
            let mut ctx = env.context();
            let in_size = op.inputs[0].size;
            let a_in = a;
            // Integer sources are not FP encodings and are never flushed.
            let a = if fop == FloatUnOp::Int2Float {
                a
            } else {
                env.flush_input(in_size, a)
            };
            if env.registers == FpRegisters::X87Arithmetic {
                anyhow::ensure!(
                    is_x87_modelled(a),
                    "x87 arithmetic of a denormal or unsupported operand not implemented"
                );
            }
            let bits = match fop {
                FloatUnOp::Sqrt => softfloat::sqrt_with_context(fmt, self.default_nan, a, &mut ctx),
                FloatUnOp::Float2Float => {
                    let src = Format::from_size(in_size).expect("validated FP source format");
                    softfloat::convert_with_context(src, fmt, a, &mut ctx)
                }
                FloatUnOp::Int2Float => {
                    if in_size <= 8 {
                        softfloat::int_to_float_with_context(
                            fmt,
                            sign_extend(a as u64, in_size),
                            &mut ctx,
                        )
                    } else {
                        // Ghidra spells unsigned 64-bit -> float as
                        // `zext:9` followed by `int2float`; keep the value's
                        // full 72+ bit signed width instead of truncating to
                        // the low 64 bits (AArch64 UCVTF Xd, #1799).
                        let bits = (in_size as u32).saturating_mul(8).min(128);
                        let value = if bits >= 128 {
                            a as i128
                        } else {
                            let shift = 128 - bits;
                            ((a << shift) as i128) >> shift
                        };
                        softfloat::int128_to_float_with_context(fmt, value, &mut ctx)
                    }
                }
                _ => anyhow::bail!("unsupported FP environment unary operation {fop:?}"),
            };
            if env.registers == FpRegisters::X87Store {
                // No stack fault, unsupported encoding or denormal-input
                // exception to model here; `finish` refuses an unmasked one.
                anyhow::ensure!(
                    is_x87_modelled(a),
                    "x87 narrowing store of a denormal or unsupported operand not implemented"
                );
                let result = bits.ok_or_else(|| anyhow::anyhow!("unsupported ext80 encoding"))?;
                anyhow::ensure!(
                    !is_subnormal(out.size, result) || env.x87_underflow_is_masked(),
                    "unmasked x87 exception delivery not implemented"
                );
                // x87 C1 denotes rounding up in magnitude, not toward +inf.
                // Widening the result is exact.
                let widened = softfloat::convert(fmt, Format::X87, result);
                let magnitude_mask = (1u128 << 79) - 1;
                let rounded_up =
                    ctx.flags.inexact && (widened & magnitude_mask) > (a & magnitude_mask);
                self.fp_status = Some(env.finish(ctx.flags, false)? | (u64::from(rounded_up) << 9));
                Some(result)
            } else if env.registers == FpRegisters::X87Arithmetic {
                let result = bits.ok_or_else(|| anyhow::anyhow!("unsupported x87 arithmetic"))?;
                self.fp_status = Some(x87_arithmetic_status(env, &ctx, result)?);
                Some(result)
            } else {
                // A signed integer bit pattern is not a floating-point denormal.
                let bits = match bits {
                    Some(res) if fop != FloatUnOp::Int2Float => {
                        Some(env.flush_result(out.size, res, &mut ctx.flags)?)
                    }
                    other => other,
                };
                self.fp_status = Some(env.finish(
                    ctx.flags,
                    fop != FloatUnOp::Int2Float && env.raises_denormal_operand(in_size, a_in),
                )?);
                bits
            }
        } else {
            float_unop_bits(
                fop,
                op.inputs[0].size,
                out.size,
                self.default_nan,
                self.trunc_overflow,
                a,
            )
        };
        let Some(res) = result else {
            anyhow::bail!(
                "{:?}: no float format for sizes {} -> {}; not computed",
                op.opcode,
                op.inputs[0].size,
                out.size
            );
        };
        if fop == FloatUnOp::Sqrt {
            self.refuse_an_unverified_default_nan(
                op.opcode,
                out.size,
                res,
                &[(op.inputs[0].size, a)],
            )?;
        }
        let res = if matches!(fop, FloatUnOp::Sqrt | FloatUnOp::Float2Float) {
            self.canonical_nan(out.size, res)
        } else {
            res
        };
        self.write_float_bits(out, res)
    }

    /// One step of an x87 rounding to an integer: the result of the `round`
    /// or `trunc` op, leaving the status word in `fp_status`. Denormals and
    /// unsupported encodings complete here, as they do on hardware.
    fn x87_integral_step(
        &mut self,
        env: FpEnvironment,
        kind: X87Integral,
        a: u128,
        out_size: u32,
    ) -> Result<u128> {
        let mut ctx = env.context();
        let rounded = softfloat::x87_round_integral(a, &mut ctx);
        let fits = |bytes| {
            matches!(
                softfloat::float_to_int(Format::X87, rounded, bytes),
                softfloat::Truncated::Value(_)
            )
        };
        let (result, invalid) = match kind {
            X87Integral::Quotient => return Ok(rounded),
            X87Integral::Frndint => (rounded, false),
            X87Integral::Fist { bytes } => (rounded, !fits(bytes)),
            X87Integral::Fisttp => (
                u128::from(crate::float_ops::float_trunc(
                    Format::X87,
                    rounded,
                    out_size,
                    self.trunc_overflow,
                )),
                !fits(out_size),
            ),
        };
        // An integer that does not fit raises invalid and nothing else.
        if invalid {
            ctx.flags = softfloat::FpFlags {
                invalid: true,
                ..Default::default()
            };
            ctx.rounded_up = false;
        }
        // Of the three, only FRNDINT reports a denormal operand.
        let denormal = kind == X87Integral::Frndint && is_x87_denormal(a);
        self.fp_status = Some(env.finish(ctx.flags, denormal)? | (u64::from(ctx.rounded_up) << 9));
        Ok(result)
    }

    /// With [`crate::arch::FloatArithmetic::NotModelled`] the guest's float
    /// unit is not IEEE 754, so no float op has a result the evaluator can
    /// compute: an error.
    fn refuse_unmodelled_float_arithmetic(&self, opcode: PcodeOpcode) -> Result<()> {
        if self.float_arithmetic == crate::arch::FloatArithmetic::NotModelled {
            anyhow::bail!(
                "{opcode:?}: this architecture's floating point is not IEEE 754 \
                 and is not modelled"
            );
        }
        Ok(())
    }

    /// With [`crate::arch::NanPolicy::Unverified`], an op that would
    /// propagate or quiet a NaN operand has a result nobody has checked
    /// against the manual (which operand wins, and what "quiet" means on the
    /// guest's NaN encoding): an error.
    fn refuse_an_unverified_nan_propagation(
        &self,
        opcode: PcodeOpcode,
        inputs: &[(u32, u128)],
    ) -> Result<()> {
        use crate::softfloat::{Format, is_nan};
        if self.nan_policy != crate::arch::NanPolicy::Unverified {
            return Ok(());
        }
        let nan = |size: u32, bits: u128| Format::from_size(size).is_some_and(|f| is_nan(f, bits));
        if inputs.iter().any(|&(size, bits)| nan(size, bits)) {
            anyhow::bail!(
                "{opcode:?} would propagate a NaN operand, and this architecture's NaN \
                 propagation has not been checked against its manual"
            );
        }
        Ok(())
    }

    /// With [`crate::arch::DefaultNan::Unverified`], a NaN result from
    /// operands that are not NaNs is the architecture's default NaN, which
    /// nobody has checked: an error, so the run stops instead of carrying a
    /// guessed value. A NaN result with a NaN operand is propagation and is
    /// left alone.
    fn refuse_an_unverified_default_nan(
        &self,
        opcode: PcodeOpcode,
        out_size: u32,
        result: u128,
        inputs: &[(u32, u128)],
    ) -> Result<()> {
        use crate::softfloat::{Format, is_nan};
        if self.default_nan != crate::arch::DefaultNan::Unverified {
            return Ok(());
        }
        let nan = |size: u32, bits: u128| Format::from_size(size).is_some_and(|f| is_nan(f, bits));
        if nan(out_size, result) && !inputs.iter().any(|&(size, bits)| nan(size, bits)) {
            anyhow::bail!(
                "{opcode:?} produced a default NaN, and this architecture's default NaN \
                 has not been checked against its manual"
            );
        }
        Ok(())
    }
}

// ── Free functions ────────────────────────────────────────────────────────────

fn sign_extend(val: u64, size: u32) -> i64 {
    // A zero-sized or full-width varnode has nothing to extend. `64 - size * 8`
    // would be 64 (a shift overflow) for the first and wrap for a wider one.
    let bits = size.saturating_mul(8);
    if bits == 0 || bits >= 64 {
        return val as i64;
    }
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

/// `value` kept to `size` bytes.
fn truncate_u128(value: u128, size: u32) -> u128 {
    let bits = size.saturating_mul(8);
    if bits == 0 || bits >= 128 {
        value
    } else {
        value & ((1u128 << bits) - 1)
    }
}

fn bool_u64(b: bool) -> u64 {
    if b { 1 } else { 0 }
}

/// Whether [`int_value_op`] computes `opcode`.
pub(crate) fn is_int_value_op(opcode: PcodeOpcode) -> bool {
    use PcodeOpcode as Op;
    matches!(
        opcode,
        Op::IntAdd
            | Op::IntSub
            | Op::IntMult
            | Op::IntAnd
            | Op::IntOr
            | Op::IntXor
            | Op::IntLeft
            | Op::IntRight
            | Op::IntSRight
            | Op::IntNegate
            | Op::Int2Comp
            | Op::IntEqual
            | Op::IntNotEqual
            | Op::IntLess
            | Op::IntLessEqual
            | Op::IntSLess
            | Op::IntSLessEqual
            | Op::IntCarry
            | Op::IntSCarry
            | Op::IntSBorrow
            | Op::IntZExt
            | Op::IntSExt
            | Op::SubPiece
            | Op::Piece
            | Op::PopCount
            | Op::LzCount
            | Op::BoolNegate
            | Op::BoolAnd
            | Op::BoolOr
            | Op::BoolXor
    )
}

/// The value of an integer or boolean op on operands of at most eight bytes.
///
/// `a` and `b` are the inputs as read (zero-extended from their `a_size` /
/// `b_size` bytes); a unary op ignores `b`. The result is what is stored,
/// to be truncated to the output's size by the store. The single definition
/// of these ops: [`Evaluator::step_narrow`] and the interpreter's compact
/// path both call it. `None` for an opcode [`is_int_value_op`] rejects.
#[inline]
pub(crate) fn int_value_op(
    opcode: PcodeOpcode,
    a: u64,
    a_size: u32,
    b: u64,
    b_size: u32,
) -> Option<u64> {
    use PcodeOpcode as Op;
    let width = a_size.saturating_mul(8).min(64);
    Some(match opcode {
        Op::IntAdd => a.wrapping_add(b),
        Op::IntSub => a.wrapping_sub(b),
        Op::IntMult => a.wrapping_mul(b),
        Op::IntAnd => a & b,
        Op::IntOr => a | b,
        Op::IntXor => a ^ b,
        Op::IntLeft => {
            if b >= u64::from(width) {
                0
            } else {
                a << (b as u32)
            }
        }
        Op::IntRight => {
            if b >= u64::from(width) {
                0
            } else {
                a >> (b as u32)
            }
        }
        Op::IntSRight => {
            let sa = sign_extend(a, a_size);
            let res = if b >= u64::from(width) {
                if sa < 0 { -1i64 } else { 0i64 }
            } else {
                sa >> (b as u32)
            };
            res as u64
        }
        Op::IntNegate => !a,
        Op::Int2Comp => (!a).wrapping_add(1),
        Op::IntEqual => bool_u64(a == b),
        Op::IntNotEqual => bool_u64(a != b),
        Op::IntLess => bool_u64(a < b),
        Op::IntLessEqual => bool_u64(a <= b),
        Op::IntSLess => bool_u64(sign_extend(a, a_size) < sign_extend(b, b_size)),
        Op::IntSLessEqual => bool_u64(sign_extend(a, a_size) <= sign_extend(b, b_size)),
        Op::IntCarry => bool_u64((a as u128 + b as u128) > size_max_u128(a_size)),
        Op::IntSCarry | Op::IntSBorrow => {
            let sa = sign_extend(a, a_size) as i128;
            let sb = sign_extend(b, a_size) as i128;
            let r = if opcode == Op::IntSCarry {
                sa + sb
            } else {
                sa - sb
            };
            // A zero-width operand has no sign bit to overflow into.
            let bits = (a_size * 8).min(64);
            bool_u64(
                bits != 0 && {
                    let min = -(1i128 << (bits - 1));
                    let max = (1i128 << (bits - 1)) - 1;
                    r < min || r > max
                },
            )
        }
        Op::IntZExt => a,
        Op::IntSExt => sign_extend(a, a_size) as u64,
        Op::SubPiece => {
            let shift = b.saturating_mul(8);
            if shift >= 64 { 0 } else { a >> shift }
        }
        Op::Piece => {
            // Eight low bytes leave no room for the high half in a `u64`; a
            // wider output is the 128-bit path's. `<<` by 64 would panic.
            let lo_bits = u64::from(b_size * 8);
            if lo_bits >= 64 { b } else { (a << lo_bits) | b }
        }
        Op::PopCount => (a & size_mask_u64(a_size)).count_ones() as u64,
        Op::LzCount => {
            let bits = width;
            let lz = if a == 0 {
                bits
            } else {
                a.leading_zeros().saturating_sub(64 - bits)
            };
            u64::from(lz)
        }
        Op::BoolNegate => bool_u64(a == 0),
        Op::BoolAnd => bool_u64(a != 0 && b != 0),
        Op::BoolOr => bool_u64(a != 0 || b != 0),
        Op::BoolXor => bool_u64((a != 0) ^ (b != 0)),
        _ => return None,
    })
}

/// Returns the inclusive maximum unsigned value for `size` bytes.
fn size_max_u128(size: u32) -> u128 {
    if size >= 16 {
        u128::MAX
    } else {
        (1u128 << (size * 8)) - 1
    }
}

/// Returns a u64 mask covering `size` bytes.
fn size_mask_u64(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (size * 8)) - 1
    }
}

fn shift_left_bytes(a: &[u8], out_len: usize, shift: Option<usize>) -> Vec<u8> {
    let mut res = vec![0u8; out_len];
    let Some(shift) = shift else {
        return res;
    };
    if shift >= out_len.saturating_mul(8) {
        return res;
    }
    let byte_shift = shift / 8;
    let bit_shift = (shift % 8) as u32;
    for (i, slot) in res.iter_mut().enumerate() {
        let Some(src) = i.checked_sub(byte_shift) else {
            continue;
        };
        let lo = a.get(src).copied().unwrap_or(0);
        *slot = if bit_shift == 0 {
            lo
        } else {
            let prev = src
                .checked_sub(1)
                .and_then(|k| a.get(k))
                .copied()
                .unwrap_or(0);
            (lo << bit_shift) | (prev >> (8 - bit_shift))
        };
    }
    res
}

fn shift_right_bytes(a: &[u8], out_len: usize, shift: Option<usize>, fill: u8) -> Vec<u8> {
    let mut res = vec![fill; out_len];
    let Some(shift) = shift else {
        return res;
    };
    if shift >= a.len().saturating_mul(8) {
        return res;
    }
    let byte_shift = shift / 8;
    let bit_shift = (shift % 8) as u32;
    for (i, slot) in res.iter_mut().enumerate() {
        let lo = i
            .checked_add(byte_shift)
            .and_then(|k| a.get(k))
            .copied()
            .unwrap_or(fill);
        *slot = if bit_shift == 0 {
            lo
        } else {
            let hi = i
                .checked_add(byte_shift)
                .and_then(|k| k.checked_add(1))
                .and_then(|k| a.get(k))
                .copied()
                .unwrap_or(fill);
            (lo >> bit_shift) | (hi << (8 - bit_shift))
        };
    }
    res
}

/// `a` widened to `len` bytes, little-endian, with its sign bit or with zeros.
fn extend_le_bytes(a: &[u8], len: usize, signed: bool) -> Vec<u8> {
    let negative = signed && a.last().is_some_and(|&b| b & 0x80 != 0);
    let mut out = vec![if negative { 0xFF } else { 0 }; len];
    let take = a.len().min(len);
    out[..take].copy_from_slice(&a[..take]);
    out
}

/// The two's complement of `a`, at its own width.
fn negate_le_bytes(a: &mut [u8]) {
    let mut carry = true;
    for byte in a {
        (*byte, carry) = (!*byte).overflowing_add(u8::from(carry));
    }
}

/// The low `len` bytes of `a * b`.
fn mul_le_bytes(a: &[u8], b: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, &x) in a.iter().enumerate().take(len) {
        let mut carry = 0u32;
        for (j, slot) in out[i..].iter_mut().enumerate() {
            let y = b.get(j).copied().unwrap_or(0);
            let v = u32::from(*slot) + u32::from(x) * u32::from(y) + carry;
            *slot = v as u8;
            carry = v >> 8;
        }
    }
    out
}

/// Long division of two little-endian integers, one bit at a time; a zero
/// divisor gives a zero quotient and remainder. Signed division truncates
/// toward zero, and the remainder takes the dividend's sign.
fn divide_le_bytes(a: &[u8], b: &[u8], len: usize, signed: bool, quotient: bool) -> Vec<u8> {
    let width = a.len().max(b.len());
    let mut a = extend_le_bytes(a, width, signed);
    let mut b = extend_le_bytes(b, width, signed);
    let a_negative = signed && a.last().is_some_and(|&x| x & 0x80 != 0);
    let b_negative = signed && b.last().is_some_and(|&x| x & 0x80 != 0);
    if a_negative {
        negate_le_bytes(&mut a);
    }
    if b_negative {
        negate_le_bytes(&mut b);
    }
    // One byte of headroom: the running remainder is shifted before it is
    // reduced.
    b.push(0);
    let mut q = vec![0u8; width];
    let mut r = vec![0u8; width + 1];
    if b.iter().any(|&x| x != 0) {
        for bit in (0..width * 8).rev() {
            let mut carry = (a[bit / 8] >> (bit % 8)) & 1;
            for byte in r.iter_mut() {
                let next = *byte >> 7;
                *byte = (*byte << 1) | carry;
                carry = next;
            }
            if cmp_le_bytes(&r, &b, false) != std::cmp::Ordering::Less {
                let mut borrow = false;
                for (x, &y) in r.iter_mut().zip(&b) {
                    let (d, first) = x.overflowing_sub(y);
                    let (d, second) = d.overflowing_sub(u8::from(borrow));
                    *x = d;
                    borrow = first || second;
                }
                q[bit / 8] |= 1 << (bit % 8);
            }
        }
    }
    let (mut value, negative) = if quotient {
        (q, a_negative != b_negative)
    } else {
        r.truncate(width);
        (r, a_negative)
    };
    if negative {
        negate_le_bytes(&mut value);
    }
    extend_le_bytes(&value, len, signed)
}

/// `INT_CARRY`, `INT_SCARRY` and `INT_SBORROW`, at the inputs' width.
fn overflow_le_bytes(a: &[u8], b: &[u8], opcode: PcodeOpcode) -> bool {
    let width = a.len().max(b.len());
    let a = extend_le_bytes(a, width, false);
    let b = extend_le_bytes(b, width, false);
    let subtract = opcode == PcodeOpcode::IntSBorrow;
    let mut carry = u16::from(subtract);
    let mut top = 0u8;
    for (&x, &y) in a.iter().zip(&b) {
        let y = if subtract { !y } else { y };
        let sum = u16::from(x) + u16::from(y) + carry;
        top = sum as u8;
        carry = sum >> 8;
    }
    if opcode == PcodeOpcode::IntCarry {
        return carry != 0;
    }
    let sign = |v: u8| v & 0x80 != 0;
    let (a_sign, b_sign) = (
        a.last().is_some_and(|&v| sign(v)),
        b.last().is_some_and(|&v| sign(v)),
    );
    (a_sign == (b_sign != subtract)) && sign(top) != a_sign
}

fn cmp_le_bytes(a: &[u8], b: &[u8], signed: bool) -> std::cmp::Ordering {
    let a_neg = signed && a.last().is_some_and(|&x| (x & 0x80) != 0);
    let b_neg = signed && b.last().is_some_and(|&x| (x & 0x80) != 0);
    if a_neg != b_neg {
        return if a_neg {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        };
    }
    let a_fill = if a_neg { 0xFF } else { 0 };
    let b_fill = if b_neg { 0xFF } else { 0 };
    let max_len = a.len().max(b.len());
    for i in (0..max_len).rev() {
        let av = a.get(i).copied().unwrap_or(a_fill);
        let bv = b.get(i).copied().unwrap_or(b_fill);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, &b) in bytes.iter().take(8).enumerate() {
        v |= (b as u64) << (i * 8);
    }
    v
}

/// Merge the status of an x87 register result. The masked invalid,
/// divide-by-zero and overflow responses are the IEEE ones already in
/// `result`; underflow (a denormal register result) and stack faults are not
/// synthesized, and `finish` refuses an unmasked exception.
fn x87_arithmetic_status(
    env: FpEnvironment,
    ctx: &softfloat::FpContext,
    result: u128,
) -> Result<u64> {
    anyhow::ensure!(
        is_x87_modelled(result) && !ctx.flags.underflow,
        "x87 denormal or underflowing arithmetic result not implemented"
    );
    Ok(env.finish(ctx.flags, false)? | (u64::from(ctx.rounded_up) << 9))
}

#[cfg(test)]
mod endian_tests {
    use super::*;

    /// A constant's value is its 64 bits: a wider read adds zeros, as the byte-wise
    /// reader does, whatever bit 63 is.
    #[test]
    fn a_wide_constant_read_is_zero_extended() {
        let mut state = MachineState::new();
        let mut solver = fission_solver::Solver::new();
        let mut eval = Evaluator::new(&mut state, &mut solver);
        let constant = Varnode::constant(i64::MIN | 5, 16);
        assert_eq!(
            eval.read_varnode_u128(&constant).unwrap(),
            0x8000_0000_0000_0005
        );
    }

    /// A big-endian guest keeps a register's most significant byte at its
    /// lowest offset: the 4-byte varnode at the register's offset is the high
    /// half, the one at offset + 4 the low half.
    #[test]
    fn big_endian_subregister_reads_and_writes_align_on_msb() {
        let mut state = MachineState::new();
        state.spaces_layout.big_endian = true;
        let reg_space = state.spaces_layout.register;
        let mut solver = fission_solver::Solver::new();
        let mut eval = Evaluator::new(&mut state, &mut solver);

        let reg = |offset: u64, size: u32| Varnode {
            space_id: reg_space,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let full = reg(0x00, 8);
        let high = reg(0x00, 4);
        let low = reg(0x04, 4);

        eval.write_varnode_u64(&full, 0x0102_0304_0506_0708)
            .expect("write full 64-bit reg");
        assert_eq!(
            eval.read_varnode_u64(&high).expect("read high"),
            0x0102_0304
        );
        assert_eq!(eval.read_varnode_u64(&low).expect("read low"), 0x0506_0708);

        eval.write_varnode_u64(&low, 0xaabb_ccdd)
            .expect("write low 32-bit subreg");
        assert_eq!(
            eval.read_varnode_u64(&full).expect("read updated full"),
            0x0102_0304_aabb_ccdd
        );
    }

    /// The last eight bytes of a space are addressable: the varnode's end is
    /// 2^64, which no `u64` holds, but none of its bytes is past it.
    #[test]
    fn big_endian_write_ends_at_the_top_of_a_space() {
        let layout = MachineState::new().spaces_layout;
        for (space_id, size) in [
            (layout.register, 8),
            (layout.unique, 3),
            (layout.ram, 8),
            (layout.ram, 1),
        ] {
            let mut state = MachineState::new();
            state.spaces_layout.big_endian = true;
            let mut solver = fission_solver::Solver::new();
            let out = Varnode {
                space_id,
                offset: 0u64.wrapping_sub(u64::from(size)),
                size,
                is_constant: false,
                constant_val: 0,
            };
            Evaluator::new(&mut state, &mut solver)
                .write_varnode_u64(&out, 0x1122_3344_5566_7788)
                .expect("write the last bytes");
            assert_eq!(
                state
                    .read_space(space_id, out.offset, size as usize)
                    .expect("read back"),
                0x1122_3344_5566_7788u64.to_be_bytes()[8 - size as usize..],
                "space {space_id}, {size} bytes"
            );
        }
    }
}
