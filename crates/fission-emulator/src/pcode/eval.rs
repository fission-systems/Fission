use crate::pcode::state::MachineState;
use anyhow::Result;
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
    /// Architectural NaN payload propagation rule for binary float ops.
    pub nan_policy: crate::arch::NanPolicy,
    /// Whether `step` reads and writes the shadow layer itself, treating each
    /// shadow id as a solver node.
    ///
    /// True for a caller that drives the evaluator on its own. False under
    /// the emulator's interpreter, which propagates the shadow after every op
    /// through the mode's own layer -- taint sets or symbolic nodes. Left on
    /// there, a taint set id was read as a solver node: a store through a
    /// tainted pointer panicked looking it up.
    pub track_shadow: bool,
}

impl<'a> Evaluator<'a> {
    pub fn new(state: &'a mut MachineState, solver: &'a mut fission_solver::Solver) -> Self {
        Self {
            state,
            solver,
            unimplemented: None,
            nan_policy: crate::arch::NanPolicy::FirstOperand,
            track_shadow: true,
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
        if size <= 8 {
            // Into a stack buffer: this is the read behind nearly every op,
            // and `read_space` allocates a `Vec` for each one.
            let mut buf = [0u8; 8];
            self.state
                .read_into(vn.space_id, vn.offset, &mut buf[..size])?;
            return Ok(if self.state.big_endian {
                crate::pcode::state::be_load(&buf[..size])
            } else {
                u64::from_le_bytes(buf)
            });
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        Ok(if self.state.big_endian {
            let low_start = data.len().saturating_sub(8);
            crate::pcode::state::be_load(&data[low_start..])
        } else {
            le_bytes_to_u64(&data)
        })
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
            let mut out = vec![0u8; size];
            if self.state.big_endian {
                let bytes = (vn.constant_val as u64).to_be_bytes();
                if size <= 8 {
                    out.copy_from_slice(&bytes[8 - size..]);
                } else {
                    out[size - 8..].copy_from_slice(&bytes);
                }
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

    fn read_varnode_le_bytes(&mut self, vn: &Varnode) -> Result<Vec<u8>> {
        let mut bytes = self.read_varnode_bytes(vn)?;
        if self.state.big_endian {
            bytes.reverse();
        }
        Ok(bytes)
    }

    fn write_varnode_le_bytes(&mut self, vn: &Varnode, le_bytes: &[u8]) -> Result<()> {
        if self.state.big_endian {
            let size = (vn.size as usize).min(le_bytes.len());
            let mut be = le_bytes[..size].to_vec();
            be.reverse();
            self.write_varnode_bytes(vn, &be)
        } else {
            self.write_varnode_bytes(vn, le_bytes)
        }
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
            return Ok(truncate_u128(vn.constant_val as i128 as u128, vn.size));
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        let mut bytes = [0u8; 16];
        let take = data.len().min(16);
        if self.state.big_endian {
            let src_start = data.len().saturating_sub(take);
            bytes[16 - take..].copy_from_slice(&data[src_start..]);
            Ok(u128::from_be_bytes(bytes))
        } else {
            bytes[..take].copy_from_slice(&data[..take]);
            Ok(u128::from_le_bytes(bytes))
        }
    }

    pub(crate) fn write_varnode_u128(&mut self, vn: &Varnode, val: u128) -> Result<()> {
        let size = (vn.size as usize).min(16);
        if self.state.big_endian {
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

    fn read_shift_count(&mut self, vn: &Varnode) -> Result<Option<usize>> {
        let bytes = self.read_varnode_le_bytes(vn)?;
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
        self.write_varnode_le_bytes(vn, &res)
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
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let res = shift_left_bytes(&a, out_len, shift);
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntRight => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let res = shift_right_bytes(&a, out_len, shift, 0);
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntSRight => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let shift = self.read_shift_count(&op.inputs[1])?;
                let fill = if a.last().is_some_and(|&b| (b & 0x80) != 0) {
                    0xFF
                } else {
                    0x00
                };
                let res = shift_right_bytes(&a, out_len, shift, fill);
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntAnd | Op::IntOr | Op::IntXor => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let b = self.read_varnode_le_bytes(&op.inputs[1])?;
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
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntNegate => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let res: Vec<u8> = (0..out_len)
                    .map(|i| !a.get(i).copied().unwrap_or(0))
                    .collect();
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntZExt => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let mut res = vec![0u8; out_len];
                let take = a.len().min(out_len);
                res[..take].copy_from_slice(&a[..take]);
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntSExt => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let fill = if a.last().is_some_and(|&b| (b & 0x80) != 0) {
                    0xFF
                } else {
                    0x00
                };
                let mut res = vec![fill; out_len];
                let take = a.len().min(out_len);
                res[..take].copy_from_slice(&a[..take]);
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::SubPiece => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let byte_offset = self.read_shift_count(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                if let Some(off) = byte_offset
                    && off < a.len()
                {
                    let take = (a.len() - off).min(out_len);
                    res[..take].copy_from_slice(&a[off..off + take]);
                }
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::Piece => {
                let hi = self.read_varnode_le_bytes(&op.inputs[0])?;
                let lo = self.read_varnode_le_bytes(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                let lo_take = lo.len().min(out_len);
                res[..lo_take].copy_from_slice(&lo[..lo_take]);
                if lo.len() < out_len {
                    let hi_take = hi.len().min(out_len - lo.len());
                    res[lo.len()..lo.len() + hi_take].copy_from_slice(&hi[..hi_take]);
                }
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntAdd => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let b = self.read_varnode_le_bytes(&op.inputs[1])?;
                let mut res = vec![0u8; out_len];
                let mut carry = 0u16;
                for (i, slot) in res.iter_mut().enumerate() {
                    let av = u16::from(a.get(i).copied().unwrap_or(0));
                    let bv = u16::from(b.get(i).copied().unwrap_or(0));
                    let sum = av + bv + carry;
                    *slot = sum as u8;
                    carry = sum >> 8;
                }
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntSub => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let b = self.read_varnode_le_bytes(&op.inputs[1])?;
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
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::Int2Comp => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let mut res = vec![0u8; out_len];
                let mut carry = 1u16;
                for (i, slot) in res.iter_mut().enumerate() {
                    let av = u16::from(!a.get(i).copied().unwrap_or(0));
                    let sum = av + carry;
                    *slot = sum as u8;
                    carry = sum >> 8;
                }
                self.write_varnode_le_bytes(&out, &res)?;
            }
            Op::IntEqual
            | Op::IntNotEqual
            | Op::IntLess
            | Op::IntLessEqual
            | Op::IntSLess
            | Op::IntSLessEqual => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let b = self.read_varnode_le_bytes(&op.inputs[1])?;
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
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
                let ones: u64 = a.iter().map(|b| u64::from(b.count_ones())).sum();
                self.write_le_u64_to_wide(&out, ones)?;
            }
            Op::LzCount => {
                let a = self.read_varnode_le_bytes(&op.inputs[0])?;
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
            other => {
                self.unimplemented = Some(other);
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn write_varnode_u64(&mut self, vn: &Varnode, val: u64) -> Result<()> {
        // Clamp to 8 bytes — SIMD varnodes (XMM = 16B, YMM = 32B) are wider than u64
        let size = (vn.size as usize).min(8);
        if self.state.big_endian {
            let bytes = val.to_be_bytes();
            self.state
                .write_space(vn.space_id, vn.offset, &bytes[8 - size..])
        } else {
            let bytes = val.to_le_bytes();
            self.state
                .write_space(vn.space_id, vn.offset, &bytes[..size])
        }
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

    /// Read a float value from a varnode.
    fn read_varnode_f64(&mut self, vn: &Varnode) -> Result<f64> {
        if vn.is_constant {
            // The constant is the raw bits of a float of the varnode's size: a
            // two- or four-byte one is a half- or single-precision value, not
            // the low bits of a double (which reads as zero or a subnormal).
            return Ok(match vn.size {
                2 => f16_to_f64(vn.constant_val as u16),
                4 => f32::from_bits(vn.constant_val as u32) as f64,
                _ => f64::from_bits(vn.constant_val as u64),
            });
        }
        let data = self
            .state
            .read_space(vn.space_id, vn.offset, vn.size as usize)?;
        Ok(if self.state.big_endian {
            match vn.size {
                2 => f16_to_f64(u16::from_be_bytes(data[..2].try_into().unwrap())),
                4 => f32::from_bits(u32::from_be_bytes(data[..4].try_into().unwrap())) as f64,
                8 => f64::from_bits(u64::from_be_bytes(data[..8].try_into().unwrap())),
                10 => x87_to_f64(&data[..10]),
                _ => {
                    tracing::warn!("read_varnode_f64: unsupported float size {}", vn.size);
                    0.0
                }
            }
        } else {
            match vn.size {
                2 => f16_to_f64(u16::from_le_bytes(data[..2].try_into().unwrap())),
                4 => f32::from_bits(u32::from_le_bytes(data[..4].try_into().unwrap())) as f64,
                8 => f64::from_bits(u64::from_le_bytes(data[..8].try_into().unwrap())),
                10 => x87_to_f64(&data[..10]),
                _ => {
                    tracing::warn!("read_varnode_f64: unsupported float size {}", vn.size);
                    0.0
                }
            }
        })
    }

    fn write_varnode_f64(&mut self, vn: &Varnode, val: f64) -> Result<()> {
        match vn.size {
            2 => {
                let raw = f64_to_f16(val);
                let bits = if self.state.big_endian {
                    raw.to_be_bytes()
                } else {
                    raw.to_le_bytes()
                };
                self.state.write_space(vn.space_id, vn.offset, &bits)
            }
            4 => {
                let raw = (val as f32).to_bits();
                let bits = if self.state.big_endian {
                    raw.to_be_bytes()
                } else {
                    raw.to_le_bytes()
                };
                self.state.write_space(vn.space_id, vn.offset, &bits)
            }
            8 => {
                let raw = val.to_bits();
                let bits = if self.state.big_endian {
                    raw.to_be_bytes()
                } else {
                    raw.to_le_bytes()
                };
                self.state.write_space(vn.space_id, vn.offset, &bits)
            }
            10 => self
                .state
                .write_space(vn.space_id, vn.offset, &f64_to_x87(val)),
            _ => {
                tracing::warn!("write_varnode_f64: unsupported float size {}", vn.size);
                Ok(())
            }
        }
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
                    let mut data = self.read_varnode_le_bytes(&op.inputs[0])?;
                    data.resize(out.size as usize, 0);
                    self.write_varnode_le_bytes(out, &data)?;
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
                let addr_node = self.read_varnode_shadow(&op.inputs[1]);
                let out = op.output.as_ref().expect("LOAD must have output");

                // The concrete access happens whatever the shadow says: this
                // is concolic execution, and a symbolic pointer still has a
                // concrete value. It used to load zero instead.
                let addr = self.read_varnode_u64(&op.inputs[1])?;
                if space_id == self.state.spaces_layout.const_space {
                    // SLEIGH `*[const]:N dynamic_offset` evaluates to the dynamic offset itself.
                    self.write_varnode_u64(out, addr)?;
                    if let Some(id) = addr_node.filter(|_| self.track_shadow) {
                        self.write_varnode_shadow(out, id);
                    }
                } else {
                    let raw = self.state.read_space(space_id, addr, out.size as usize)?;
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
                    self.state.write_space(out.space_id, out.offset, &raw)?;
                    // After the concrete bytes, which clear the shadow they cover.
                    if let Some(id) = node {
                        self.write_varnode_shadow(out, id);
                    }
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
                let bytes = self.read_varnode_bytes(&op.inputs[2])?;
                self.state.write_space(space_id, addr, &bytes)?;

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

            // ── Float arithmetic ──────────────────────────────────────────────
            PcodeOpcode::FloatAdd => {
                self.eval_float_binop(op, crate::float_ops::FloatBinOp::Add, |a, b| a + b)?;
            }
            PcodeOpcode::FloatSub => {
                self.eval_float_binop(op, crate::float_ops::FloatBinOp::Sub, |a, b| a - b)?;
            }
            PcodeOpcode::FloatMult => {
                self.eval_float_binop(op, crate::float_ops::FloatBinOp::Mul, |a, b| a * b)?;
            }
            PcodeOpcode::FloatDiv => {
                self.eval_float_binop(op, crate::float_ops::FloatBinOp::Div, |a, b| a / b)?;
            }
            PcodeOpcode::FloatNeg => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Neg, |a| -a)?;
            }
            PcodeOpcode::FloatAbs => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Abs, |a| a.abs())?;
            }
            PcodeOpcode::FloatSqrt => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Sqrt, |a| a.sqrt())?;
            }
            PcodeOpcode::FloatCeil => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Ceil, |a| a.ceil())?;
            }
            PcodeOpcode::FloatFloor => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Floor, |a| a.floor())?;
            }
            PcodeOpcode::FloatRound => {
                self.eval_float_unop(op, crate::float_ops::FloatUnOp::Round, |a| a.round())?;
            }

            // ── Float comparison ──────────────────────────────────────────────
            PcodeOpcode::FloatEqual => {
                let a = self.read_varnode_f64(&op.inputs[0])?;
                let b = self.read_varnode_f64(&op.inputs[1])?;
                let o = op.output.as_ref().expect("FLOAT_EQUAL must have output");
                self.write_varnode_u64(o, bool_u64(a == b))?;
            }
            PcodeOpcode::FloatNotEqual => {
                let a = self.read_varnode_f64(&op.inputs[0])?;
                let b = self.read_varnode_f64(&op.inputs[1])?;
                let o = op.output.as_ref().expect("FLOAT_NOTEQUAL must have output");
                self.write_varnode_u64(o, bool_u64(a != b))?;
            }
            PcodeOpcode::FloatLess => {
                let a = self.read_varnode_f64(&op.inputs[0])?;
                let b = self.read_varnode_f64(&op.inputs[1])?;
                let o = op.output.as_ref().expect("FLOAT_LESS must have output");
                self.write_varnode_u64(o, bool_u64(a < b))?;
            }
            PcodeOpcode::FloatLessEqual => {
                let a = self.read_varnode_f64(&op.inputs[0])?;
                let b = self.read_varnode_f64(&op.inputs[1])?;
                let o = op
                    .output
                    .as_ref()
                    .expect("FLOAT_LESSEQUAL must have output");
                self.write_varnode_u64(o, bool_u64(a <= b))?;
            }
            PcodeOpcode::FloatNan => {
                let a = self.read_varnode_f64(&op.inputs[0])?;
                let o = op.output.as_ref().expect("FLOAT_NAN must have output");
                self.write_varnode_u64(o, bool_u64(a.is_nan()))?;
            }

            // ── Float ↔ Integer conversions ────────────────────────────────────
            PcodeOpcode::FloatInt2Float => {
                let val_raw = self.read_varnode_u64(&op.inputs[0])?;
                let out = op.output.as_ref().expect("INT2FLOAT must have output");
                let sz = op.inputs[0].size;
                let ival = sign_extend(val_raw, sz);
                self.write_varnode_f64(out, ival as f64)?;
            }
            PcodeOpcode::FloatFloat2Float => {
                // Precision conversion (e.g. f32 → f64 or vice versa)
                let val = self.read_varnode_f64(&op.inputs[0])?;
                let out = op.output.as_ref().expect("FLOAT2FLOAT must have output");
                self.write_varnode_f64(out, val)?;
            }
            PcodeOpcode::FloatTrunc => {
                // Float → signed integer (truncate toward zero)
                let val = self.read_varnode_f64(&op.inputs[0])?;
                let out = op.output.as_ref().expect("TRUNC must have output");
                let ival = val.trunc() as i64;
                self.write_varnode_u64(out, ival as u64)?;
            }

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
                return Ok(StepResult::Branch(target));
            }
            PcodeOpcode::Return => {
                let target = self.read_varnode_u64(&op.inputs[0])?;
                return Ok(StepResult::Branch(target));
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
                // Constant pool reference — return 0 (stub; real JVM analysis
                // unsupported). A stub is not semantics: count it, so a run
                // that went through one says so.
                tracing::warn!("CPOOLREF not supported; returning 0");
                self.unimplemented = Some(op.opcode);
                if let Some(out) = &op.output {
                    let out = out.clone();
                    self.write_varnode_u64(&out, 0)?;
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

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Read two binary inputs + output varnode reference.
    fn int_binary<'b>(&mut self, op: &'b PcodeOp) -> Result<(u64, u64, &'b Varnode)> {
        let a = self.read_varnode_u64(&op.inputs[0])?;
        let b = self.read_varnode_u64(&op.inputs[1])?;
        let out = op.output.as_ref().expect("Binary op must have output");
        Ok((a, b, out))
    }

    fn eval_float_binop(
        &mut self,
        op: &PcodeOp,
        fop: crate::float_ops::FloatBinOp,
        fallback: impl FnOnce(f64, f64) -> f64,
    ) -> Result<()> {
        let out = op
            .output
            .as_ref()
            .expect("Float binary op must have output");
        // Half, single and double precision go through the float helper, so
        // the guest's NaN policy applies. Two bytes falling back to host
        // `f64` arithmetic left fp16 NaN propagation to the host CPU's rule.
        if matches!(out.size, 2 | 4 | 8)
            && op.inputs[0].size == out.size
            && op.inputs[1].size == out.size
        {
            let a_bits = self.read_varnode_u64(&op.inputs[0])?;
            let b_bits = self.read_varnode_u64(&op.inputs[1])?;
            let res = crate::float_ops::float_binop_with_policy(
                fop as u32,
                out.size,
                self.nan_policy,
                a_bits,
                b_bits,
            );
            return self.write_varnode_u64(out, res);
        }
        let a = self.read_varnode_f64(&op.inputs[0])?;
        let b = self.read_varnode_f64(&op.inputs[1])?;
        self.write_varnode_f64(out, fallback(a, b))
    }

    fn eval_float_unop(
        &mut self,
        op: &PcodeOp,
        fop: crate::float_ops::FloatUnOp,
        fallback: impl FnOnce(f64) -> f64,
    ) -> Result<()> {
        let out = op.output.as_ref().expect("Float unary op must have output");
        if matches!(out.size, 2 | 4 | 8) && op.inputs[0].size == out.size {
            let a_bits = self.read_varnode_u64(&op.inputs[0])?;
            let res = crate::float_ops::float_unop(fop as u32, out.size, out.size, a_bits);
            return self.write_varnode_u64(out, res);
        }
        let a = self.read_varnode_f64(&op.inputs[0])?;
        self.write_varnode_f64(out, fallback(a))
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

/// The low eight bytes, little-endian.
///
/// `take(8)` and not `enumerate` over everything: `read_varnode_u64`'s own
/// documentation says it "stops at eight, which is right for arithmetic and
/// wrong for anything that just moves data", and this is where it was
/// supposed to stop. A wider varnode -- a sixteen-byte XMM register reaching
/// here through the memory observer, which reads the output of a SIMD load to
/// report its value -- shifted past sixty-three. In a debug build that panics;
/// in a release build it wraps, and the observer reports a number that is
/// quietly wrong.
/// Decode an IEEE 754 binary16 (half-precision) value into `f64`.
///
/// Every binary16 value — including subnormals, signed zero, infinities, and
/// NaN payloads — is exactly representable in `f64`.
pub(crate) fn f16_to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let exp = (bits >> 10) & 0x1f;
    let frac = bits & 0x03ff;
    if exp == 0 {
        if frac == 0 {
            return f64::from_bits(sign);
        }
        // Subnormal: normalize the 10-bit significand into IEEE binary64.
        let shift = frac.leading_zeros() - 5;
        let exp64 = u64::from(1023 - 14 - shift) << 52;
        let frac64 = u64::from((frac << shift) & 0x03ff) << 42;
        return f64::from_bits(sign | exp64 | frac64);
    }
    if exp == 0x1f {
        let frac64 = if frac == 0 { 0 } else { u64::from(frac) << 42 };
        return f64::from_bits(sign | (0x7ffu64 << 52) | frac64);
    }
    let exp64 = (u64::from(exp) + 1023 - 15) << 52;
    let frac64 = u64::from(frac) << 42;
    f64::from_bits(sign | exp64 | frac64)
}

/// Encode an `f64` as IEEE 754 binary16 (half-precision) using round-to-nearest,
/// ties-to-even directly from `f64` (avoiding double rounding via `f32`).
pub(crate) fn f64_to_f16(val: f64) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 48) as u16) & 0x8000;
    let exp11 = ((bits >> 52) & 0x7ff) as i32;
    let mant52 = bits & 0x000f_ffff_ffff_ffff;
    if exp11 == 0x7ff {
        if mant52 == 0 {
            return sign | 0x7c00;
        }
        // Quiet NaN, preserving sign and the top 10 payload bits. Setting the
        // quiet bit guarantees a NaN with only low payload bits stays NaN.
        return sign | 0x7e00 | (((mant52 >> 42) as u16) & 0x03ff);
    }
    if exp11 == 0 {
        // Zero and f64 subnormals underflow to signed binary16 zero.
        return sign;
    }
    let unbiased = exp11 - 1023;
    let exp16 = unbiased + 15;
    if exp16 >= 31 {
        return sign | 0x7c00;
    }
    if exp16 >= 1 {
        let frac10 = (mant52 >> 42) as u16;
        let rem = mant52 & ((1u64 << 42) - 1);
        let half = 1u64 << 41;
        let round_up = rem > half || (rem == half && (frac10 & 1) != 0);
        let mag = ((exp16 as u16) << 10) | frac10;
        return sign | if round_up { mag + 1 } else { mag };
    }
    if unbiased < -25 {
        return sign;
    }
    // Subnormal binary16 (value = sig53 * 2^(unbiased - 52) -> frac10 * 2^-24).
    let shift = (28 - unbiased) as u32;
    let sig53 = (1u64 << 52) | mant52;
    let frac10 = (sig53 >> shift) as u16;
    let rem = sig53 & ((1u64 << shift) - 1);
    let half = 1u64 << (shift - 1);
    let round_up = rem > half || (rem == half && (frac10 & 1) != 0);
    let mag = if round_up { frac10 + 1 } else { frac10 };
    sign | mag
}

/// Decode an x87 80-bit extended value: a 64-bit significand with an explicit
/// integer bit, then a sign bit and a 15-bit exponent (bias 16383). Values
/// outside `f64`'s range become infinity or zero.
fn x87_to_f64(data: &[u8]) -> f64 {
    let frac = u64::from_le_bytes(data[..8].try_into().unwrap());
    let sign_exp = u16::from_le_bytes(data[8..10].try_into().unwrap());
    let negative = sign_exp >> 15 != 0;
    let exp = (sign_exp & 0x7fff) as i32;
    let magnitude = if exp == 0x7fff {
        if frac << 1 == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else if frac == 0 {
        0.0
    } else {
        // value = frac * 2^(exp - 16383 - 63); a denormal has exponent 1.
        let k = (if exp == 0 { 1 } else { exp }) - 16383 - 63;
        // Two steps, so an intermediate power of two does not overflow or
        // vanish while the product is still representable.
        let half = k / 2;
        (frac as f64) * 2f64.powi(half) * 2f64.powi(k - half)
    };
    if negative { -magnitude } else { magnitude }
}

/// Encode an `f64` as an x87 80-bit extended value. Every `f64` is exactly
/// representable, subnormals included.
fn f64_to_x87(val: f64) -> [u8; 10] {
    let bits = val.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exp11 = ((bits >> 52) & 0x7ff) as i32;
    let mant = bits & ((1u64 << 52) - 1);
    let (exp15, frac): (u16, u64) = if exp11 == 0x7ff {
        // Infinity has only the integer bit set; a NaN also sets the top
        // fraction bit (a quiet NaN).
        (
            0x7fff,
            if mant == 0 {
                1 << 63
            } else {
                0xc000_0000_0000_0000
            },
        )
    } else if exp11 == 0 {
        if mant == 0 {
            (0, 0)
        } else {
            // A subnormal double: normalise it into the wider format.
            let lz = mant.leading_zeros() as i32;
            ((63 - lz - 1074 + 16383) as u16, mant << lz)
        }
    } else {
        ((exp11 - 1023 + 16383) as u16, (1u64 << 63) | (mant << 11))
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&frac.to_le_bytes());
    out[8..].copy_from_slice(&(sign | exp15).to_le_bytes());
    out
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

#[cfg(test)]
mod x87_tests {
    use super::*;

    #[test]
    fn x87_encoding_round_trips_and_matches_known_values() {
        // 1.0 is the integer bit alone at exponent 16383.
        let one = f64_to_x87(1.0);
        assert_eq!(u64::from_le_bytes(one[..8].try_into().unwrap()), 1 << 63);
        assert_eq!(u16::from_le_bytes(one[8..].try_into().unwrap()), 0x3fff);
        assert_eq!(f64_to_x87(-0.0)[9], 0x80);
        for v in [
            1.0,
            -2.5,
            0.1,
            1e300,
            -1e-300,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            f64::MAX,
            0.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(x87_to_f64(&f64_to_x87(v)).to_bits(), v.to_bits(), "{v:e}");
        }
        assert!(x87_to_f64(&f64_to_x87(f64::NAN)).is_nan());
    }
}

#[cfg(test)]
mod f16_tests {
    use super::*;

    #[test]
    fn f16_exhaustive_round_trip() {
        for bits in 0u16..=u16::MAX {
            let val = f16_to_f64(bits);
            let exp = (bits >> 10) & 0x1f;
            let frac = bits & 0x03ff;
            if exp == 0x1f && frac != 0 {
                assert!(val.is_nan(), "0x{bits:04x} must decode as NaN");
                assert_eq!(f64_to_f16(val), bits | 0x0200, "NaN 0x{bits:04x}");
            } else {
                assert_eq!(
                    f64_to_f16(val),
                    bits,
                    "0x{bits:04x} ({val:e}) failed round-trip"
                );
            }
        }
    }

    #[test]
    fn f16_known_values_match_ieee_binary16() {
        assert_eq!(f16_to_f64(0x0000).to_bits(), 0.0f64.to_bits());
        assert_eq!(f16_to_f64(0x8000).to_bits(), (-0.0f64).to_bits());
        assert_eq!(f16_to_f64(0x3c00), 1.0);
        assert_eq!(f16_to_f64(0xbc00), -1.0);
        assert_eq!(f16_to_f64(0x3e00), 1.5);
        assert_eq!(f16_to_f64(0x7bff), 65504.0);
        assert_eq!(f16_to_f64(0x0400), 2f64.powi(-14));
        assert_eq!(f16_to_f64(0x0001), 2f64.powi(-24));
        assert_eq!(f16_to_f64(0x03ff), 1023.0 * 2f64.powi(-24));
        assert_eq!(f16_to_f64(0x7c00), f64::INFINITY);
        assert_eq!(f16_to_f64(0xfc00), f64::NEG_INFINITY);

        assert_eq!(f64_to_f16(0.0), 0x0000);
        assert_eq!(f64_to_f16(-0.0), 0x8000);
        assert_eq!(f64_to_f16(1.0), 0x3c00);
        assert_eq!(f64_to_f16(-1.0), 0xbc00);
        assert_eq!(f64_to_f16(1.5), 0x3e00);
        assert_eq!(f64_to_f16(65504.0), 0x7bff);
        assert_eq!(f64_to_f16(2f64.powi(-14)), 0x0400);
        assert_eq!(f64_to_f16(2f64.powi(-24)), 0x0001);
        assert_eq!(f64_to_f16(1023.0 * 2f64.powi(-24)), 0x03ff);
        assert_eq!(f64_to_f16(f64::INFINITY), 0x7c00);
        assert_eq!(f64_to_f16(f64::NEG_INFINITY), 0xfc00);
    }

    #[test]
    fn f16_rounding_boundaries_and_nan_payloads() {
        // Overflow threshold at 65520.0 (halfway between 65504 and 2^16).
        assert_eq!(f64_to_f16(65520.0), 0x7c00);
        assert_eq!(f64_to_f16(65519.999), 0x7bff);
        assert_eq!(f64_to_f16(-65520.0), 0xfc00);
        assert_eq!(f64_to_f16(-65519.999), 0xfbff);

        // Underflow / subnormal ties-to-even.
        let half_subnormal = 2f64.powi(-25);
        assert_eq!(f64_to_f16(half_subnormal), 0x0000);
        assert_eq!(
            f64_to_f16(f64::from_bits(half_subnormal.to_bits() + 1)),
            0x0001
        );
        assert_eq!(f64_to_f16(3.0 * half_subnormal), 0x0002);
        assert_eq!(f64_to_f16(5.0 * half_subnormal), 0x0002);
        assert_eq!(f64_to_f16(-2f64.powi(-26)), 0x8000);
        assert_eq!(f64_to_f16(-f64::MIN_POSITIVE), 0x8000);

        // Subnormal-to-normal carry at 2^-14 - 2^-25.
        assert_eq!(f64_to_f16(2f64.powi(-14) - half_subnormal), 0x0400);
        assert_eq!(
            f64_to_f16(2f64.powi(-14) - half_subnormal - 2f64.powi(-26)),
            0x03ff
        );

        // Direct f64 -> f16 must not double-round through f32.
        let just_below_mid_even = 1.0 + 2f64.powi(-11) - 2f64.powi(-25);
        let just_below_mid_odd = (1.0 + 2f64.powi(-10)) + 2f64.powi(-11) - 2f64.powi(-25);
        assert_eq!(f64_to_f16(just_below_mid_even), 0x3c00);
        assert_eq!(f64_to_f16(just_below_mid_odd), 0x3c01);

        // A double NaN whose only set payload bit is below bit 42 must stay NaN.
        assert_eq!(f64_to_f16(f64::from_bits(0x7ff0_0000_0000_0001)), 0x7e00);
        assert_eq!(f64_to_f16(f64::from_bits(0xfff0_0000_0000_0001)), 0xfe00);
    }
}

#[cfg(test)]
mod endian_tests {
    use super::*;

    #[test]
    fn big_endian_subregister_reads_and_writes_align_on_msb() {
        let mut state = MachineState::new();
        state.big_endian = true;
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

    #[test]
    fn load_from_const_space_returns_pointer_value() {
        let mut state = MachineState::new();
        let const_space = state.spaces_layout.const_space;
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
        let ptr = reg(0x00, 8);
        let out = reg(0x08, 8);
        eval.write_varnode_u64(&ptr, 0x8000_0000_0000_0001)
            .expect("write ptr");

        let op = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Load,
            address: 0x1000,
            output: Some(out.clone()),
            inputs: vec![Varnode::constant(const_space as i64, 4), ptr],
            asm_mnemonic: None,
        };
        eval.step(&op).expect("const-space Load must succeed");
        assert_eq!(
            eval.read_varnode_u64(&out).expect("read out"),
            0x8000_0000_0000_0001
        );
    }
}
