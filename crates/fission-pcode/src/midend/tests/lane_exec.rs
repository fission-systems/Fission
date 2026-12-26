//! Run what the builder printed and compare the memory it leaves behind.
//!
//! A test that looks for `|` and `<< 64` in the output passes with the halves
//! swapped, and cannot see a variable read before the path assigns it. These
//! tests evaluate the printed tree on concrete inputs: every byte stored has to
//! be the byte the machine code stores, and reading a variable nothing on the
//! path has assigned is an error.

use super::unrolled_remainder_loop::lift_x86_64;
use super::*;
use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, HirUnaryOp};
use std::collections::{BTreeMap, HashMap};

const BASE: u64 = 0x1000;
const SOURCE: u64 = 0x1_0000;
const DESTINATION: u64 = 0x2_0000;

fn bits_of(ty: &NirType) -> u32 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } | NirType::Float { bits } => *bits,
        NirType::Ptr(_) => 64,
        NirType::Aggregate { size, .. } => size * 8,
        other => panic!("no width for {other:?}"),
    }
}

fn bytes_of(ty: &NirType) -> u32 {
    bits_of(ty).div_ceil(8)
}

fn truncate(value: u128, bits: u32) -> u128 {
    if bits >= 128 {
        value
    } else {
        value & ((1u128 << bits) - 1)
    }
}

fn signed(value: u128, bits: u32) -> i128 {
    let shift = 128 - bits.min(128);
    ((value << shift) as i128) >> shift
}

/// A value and the type it was computed in.
#[derive(Debug, Clone)]
struct Value {
    bits: u128,
    ty: NirType,
}

impl Value {
    fn is_signed(&self) -> bool {
        matches!(self.ty, NirType::Int { signed: true, .. })
    }

    /// The value as `width` bits, extended as its own type says.
    fn extended(&self, width: u32) -> u128 {
        let own = bits_of(&self.ty);
        if self.is_signed() {
            truncate(signed(self.bits, own) as u128, width)
        } else {
            truncate(self.bits, width)
        }
    }
}

enum Flow {
    Next,
    Break,
    Continue,
    Return,
}

struct Machine {
    memory: BTreeMap<u64, u8>,
    variables: HashMap<String, Value>,
    types: HashMap<String, NirType>,
    steps: u32,
}

impl Machine {
    fn load(&self, address: u64, size: u32) -> Result<u128, String> {
        (0..u64::from(size)).try_fold(0u128, |value, byte| {
            let held = self
                .memory
                .get(&(address + byte))
                .ok_or_else(|| format!("load from unmapped {:#x}", address + byte))?;
            Ok(value | u128::from(*held) << (8 * byte))
        })
    }

    fn store(&mut self, address: u64, size: u32, value: u128) {
        for byte in 0..u64::from(size) {
            self.memory
                .insert(address + byte, (value >> (8 * byte)) as u8);
        }
    }

    fn address_of_element(
        &mut self,
        base: &HirExpr,
        index: &HirExpr,
        element: &NirType,
    ) -> Result<u64, String> {
        let base = self.eval(base)?.bits as u64;
        let index = self.eval(index)?;
        let index = index.extended(64) as u64;
        Ok(base.wrapping_add(index.wrapping_mul(u64::from(bytes_of(element)))))
    }

    fn eval(&mut self, expr: &HirExpr) -> Result<Value, String> {
        Ok(match expr {
            HirExpr::Var(name) => self
                .variables
                .get(name)
                .cloned()
                .ok_or_else(|| format!("`{name}` is read before it is assigned"))?,
            HirExpr::Const(value, ty) => Value {
                bits: truncate(*value as i128 as u128, bits_of(ty)),
                ty: ty.clone(),
            },
            HirExpr::Cast { ty, expr } => {
                let value = self.eval(expr)?;
                let bits = if *ty == NirType::Bool {
                    u128::from(value.bits != 0)
                } else {
                    value.extended(bits_of(ty))
                };
                Value {
                    bits,
                    ty: ty.clone(),
                }
            }
            HirExpr::Unary { op, expr, ty } => {
                let value = self.eval(expr)?;
                let bits = match op {
                    HirUnaryOp::Neg => value.extended(128).wrapping_neg(),
                    HirUnaryOp::Not => u128::from(value.bits == 0),
                    HirUnaryOp::BitNot => !value.extended(128),
                };
                Value {
                    bits: truncate(bits, bits_of(ty)),
                    ty: ty.clone(),
                }
            }
            HirExpr::Binary { op, lhs, rhs, ty } => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                let operand = bits_of(&left.ty).max(bits_of(&right.ty));
                let (l, r) = (left.extended(128), right.extended(128));
                let (sl, sr) = (signed(left.bits, operand), signed(right.bits, operand));
                let signed_operands = left.is_signed() && right.is_signed();
                let ordered = |unsigned: std::cmp::Ordering| {
                    if signed_operands {
                        sl.cmp(&sr)
                    } else {
                        unsigned
                    }
                };
                let bits = match op {
                    HirBinaryOp::Add => l.wrapping_add(r),
                    HirBinaryOp::Sub => l.wrapping_sub(r),
                    HirBinaryOp::Mul => l.wrapping_mul(r),
                    HirBinaryOp::Div => l.checked_div(r).ok_or("division by zero")?,
                    HirBinaryOp::Mod => l.checked_rem(r).ok_or("division by zero")?,
                    HirBinaryOp::And => l & r,
                    HirBinaryOp::Or => l | r,
                    HirBinaryOp::Xor => l ^ r,
                    HirBinaryOp::LogicalAnd => u128::from(left.bits != 0 && right.bits != 0),
                    HirBinaryOp::LogicalOr => u128::from(left.bits != 0 || right.bits != 0),
                    HirBinaryOp::Shl => l.checked_shl(r as u32).unwrap_or(0),
                    HirBinaryOp::Shr => truncate(left.bits, bits_of(&left.ty))
                        .checked_shr(r as u32)
                        .unwrap_or(0),
                    HirBinaryOp::Sar => {
                        (signed(left.bits, bits_of(&left.ty)) >> (r as u32).min(127)) as u128
                    }
                    HirBinaryOp::Eq => u128::from(l == r),
                    HirBinaryOp::Ne => u128::from(l != r),
                    HirBinaryOp::Lt => u128::from(ordered(l.cmp(&r)).is_lt()),
                    HirBinaryOp::Le => u128::from(ordered(l.cmp(&r)).is_le()),
                    HirBinaryOp::Gt => u128::from(ordered(l.cmp(&r)).is_gt()),
                    HirBinaryOp::Ge => u128::from(ordered(l.cmp(&r)).is_ge()),
                    HirBinaryOp::SLt => u128::from(sl < sr),
                    HirBinaryOp::SLe => u128::from(sl <= sr),
                    HirBinaryOp::SGt => u128::from(sl > sr),
                    HirBinaryOp::SGe => u128::from(sl >= sr),
                };
                Value {
                    bits: truncate(bits, bits_of(ty)),
                    ty: ty.clone(),
                }
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                let taken = if self.eval(cond)?.bits != 0 {
                    then_expr
                } else {
                    else_expr
                };
                Value {
                    bits: self.eval(taken)?.extended(bits_of(ty)),
                    ty: ty.clone(),
                }
            }
            HirExpr::Load { ptr, ty } => {
                let address = self.eval(ptr)?.bits as u64;
                Value {
                    bits: self.load(address, bytes_of(ty))?,
                    ty: ty.clone(),
                }
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let address = self.address_of_element(base, index, elem_ty)?;
                Value {
                    bits: self.load(address, bytes_of(elem_ty))?,
                    ty: elem_ty.clone(),
                }
            }
            HirExpr::PtrOffset { base, offset } => {
                let base = self.eval(base)?;
                Value {
                    bits: u128::from((base.bits as u64).wrapping_add(*offset as u64)),
                    ty: base.ty,
                }
            }
            HirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let address = (self.eval(base)?.bits as u64) + u64::from(*offset);
                Value {
                    bits: self.load(address, bytes_of(ty))?,
                    ty: ty.clone(),
                }
            }
            HirExpr::AggregateCopy { src, size } => {
                let address = self.eval(src)?.bits as u64;
                Value {
                    bits: self.load(address, *size)?,
                    ty: NirType::Int {
                        bits: size * 8,
                        signed: false,
                    },
                }
            }
            // A call to code the test does not model, or a user operation,
            // gives zero: a byte that should come from it is checkably zero,
            // and one that should not is checkably something else.
            HirExpr::Call { target, ty, .. }
                if !target.starts_with("__") || target.starts_with("__pcodeop") =>
            {
                Value {
                    bits: 0,
                    ty: ty.clone(),
                }
            }
            other => return Err(format!("cannot evaluate {other:?}")),
        })
    }

    fn run(&mut self, body: &[HirStmt]) -> Result<Flow, String> {
        for stmt in body {
            self.steps += 1;
            if self.steps > 10_000 {
                return Err("does not terminate".into());
            }
            match stmt {
                HirStmt::Assign { lhs, rhs, .. } => {
                    let value = self.eval(rhs)?;
                    match lhs {
                        HirLValue::Var(name) => {
                            let ty = self.types.get(name).unwrap_or(&value.ty).clone();
                            let bits = value.extended(bits_of(&ty));
                            self.variables.insert(name.clone(), Value { bits, ty });
                        }
                        HirLValue::Deref { ptr, ty } => {
                            let address = self.eval(ptr)?.bits as u64;
                            self.store(address, bytes_of(ty), value.extended(bits_of(ty)));
                        }
                        HirLValue::Index {
                            base,
                            index,
                            elem_ty,
                        } => {
                            let address = self.address_of_element(base, index, elem_ty)?;
                            let bits = value.extended(bits_of(elem_ty));
                            self.store(address, bytes_of(elem_ty), bits);
                        }
                        HirLValue::FieldAccess {
                            base, offset, ty, ..
                        } => {
                            let address = (self.eval(base)?.bits as u64) + u64::from(*offset);
                            self.store(address, bytes_of(ty), value.extended(bits_of(ty)));
                        }
                    }
                }
                HirStmt::Expr(expr, _) => {
                    self.eval(expr)?;
                }
                HirStmt::Block(body) => match self.run(body)? {
                    Flow::Next => {}
                    other => return Ok(other),
                },
                HirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let taken = if self.eval(cond)?.bits != 0 {
                        then_body
                    } else {
                        else_body
                    };
                    match self.run(taken)? {
                        Flow::Next => {}
                        other => return Ok(other),
                    }
                }
                HirStmt::While { cond, body, .. } => {
                    while self.eval(cond)?.bits != 0 {
                        match self.run(body)? {
                            Flow::Break => break,
                            Flow::Return => return Ok(Flow::Return),
                            Flow::Next | Flow::Continue => {}
                        }
                    }
                }
                HirStmt::DoWhile { body, cond, .. } => loop {
                    match self.run(body)? {
                        Flow::Break => break,
                        Flow::Return => return Ok(Flow::Return),
                        Flow::Next | Flow::Continue => {}
                    }
                    if self.eval(cond)?.bits == 0 {
                        break;
                    }
                },
                HirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init {
                        self.run(std::slice::from_ref(init.as_ref()))?;
                    }
                    loop {
                        if let Some(cond) = cond
                            && self.eval(cond)?.bits == 0
                        {
                            break;
                        }
                        match self.run(body)? {
                            Flow::Break => break,
                            Flow::Return => return Ok(Flow::Return),
                            Flow::Next | Flow::Continue => {}
                        }
                        if let Some(update) = update {
                            self.run(std::slice::from_ref(update.as_ref()))?;
                        }
                    }
                }
                HirStmt::Return(..) => return Ok(Flow::Return),
                HirStmt::Break => return Ok(Flow::Break),
                HirStmt::Continue => return Ok(Flow::Continue),
                other => return Err(format!("cannot run {other:?}")),
            }
        }
        Ok(Flow::Next)
    }
}

/// A function's printed code and the tree it was printed from.
struct Printed {
    code: String,
    function: HirFunction,
}

fn print_x86_64(code: &[u8]) -> Printed {
    let pcode = lift_x86_64(code, BASE);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    let output = render_nir_with_context_output(&pcode, "lanes", BASE, &options, None, None)
        .expect("renders");
    eprintln!("{}", output.code);
    Printed {
        code: output.code,
        function: output.printed_hir.expect("the printed tree"),
    }
}

impl Printed {
    /// Run the function with `arguments` in its parameters, in order, over
    /// memory holding `source` at [`SOURCE`], and return the `size` bytes it
    /// leaves at [`DESTINATION`].
    fn run(&self, arguments: &[u64], source: &[u8], size: u32) -> Vec<u8> {
        let mut machine = Machine {
            memory: BTreeMap::new(),
            variables: HashMap::new(),
            types: self
                .function
                .locals
                .iter()
                .chain(&self.function.params)
                .map(|binding| (binding.name.clone(), binding.ty.clone()))
                .collect(),
            steps: 0,
        };
        for (address, &byte) in (SOURCE..).zip(source) {
            machine.memory.insert(address, byte);
        }
        for (param, &argument) in self.function.params.iter().zip(arguments) {
            machine.variables.insert(
                param.name.clone(),
                Value {
                    bits: truncate(u128::from(argument), bits_of(&param.ty)),
                    ty: param.ty.clone(),
                },
            );
        }
        // A declaration with an initializer is an assignment at entry.
        let body = &self.function.body;
        for binding in &self.function.locals {
            if let Some(initializer) = &binding.initializer {
                match machine.eval(initializer) {
                    Ok(value) => {
                        let bits = value.extended(bits_of(&binding.ty));
                        let ty = binding.ty.clone();
                        machine
                            .variables
                            .insert(binding.name.clone(), Value { bits, ty });
                    }
                    Err(error) => panic!("{error}, with arguments {arguments:x?}:\n{}", self.code),
                }
            }
        }
        if let Err(error) = machine.run(body) {
            panic!("{error}, with arguments {arguments:x?}:\n{}", self.code);
        }
        (DESTINATION..DESTINATION + u64::from(size))
            .map(|address| {
                *machine.memory.get(&address).unwrap_or_else(|| {
                    panic!(
                        "{address:#x} is not stored, with arguments {arguments:x?}:\n{}",
                        self.code
                    )
                })
            })
            .collect()
    }
}

/// 32 bytes no two of which are alike.
fn sample() -> Vec<u8> {
    (0..32u8)
        .map(|byte| byte.wrapping_mul(37).wrapping_add(11))
        .collect()
}

fn dword(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"))
}

fn check_x86_64(
    code: &[u8],
    cases: &[&[u64]],
    size: u32,
    expected: impl Fn(&[u64], &[u8]) -> Vec<u8>,
) {
    let printed = print_x86_64(code);
    assert!(!printed.code.contains("UNRECOVERED"), "{}", printed.code);
    let source = sample();
    for arguments in cases {
        assert_eq!(
            printed.run(arguments, &source, size),
            expected(arguments, &source),
            "with arguments {arguments:x?}:\n{}",
            printed.code
        );
    }
}

/// `movsd xmm0, [rsi]; movhps xmm0, [rsi+8]; movdqu [rdi], xmm0`.
#[test]
fn the_halves_of_a_loaded_vector_keep_their_places() {
    check_x86_64(
        &[
            0xf2, 0x0f, 0x10, 0x06, 0x0f, 0x16, 0x46, 0x08, 0xf3, 0x0f, 0x7f, 0x07, 0xc3,
        ],
        &[&[DESTINATION, SOURCE]],
        16,
        |_, source| source[..16].to_vec(),
    );
}

/// `movq xmm0, rdi; movq xmm1, rsi; punpcklqdq xmm0, xmm1; movdqu [rdx], xmm0`.
#[test]
fn the_first_integer_is_the_low_half_of_the_vector() {
    check_x86_64(
        &[
            0x66, 0x48, 0x0f, 0x6e, 0xc7, 0x66, 0x48, 0x0f, 0x6e, 0xce, 0x66, 0x0f, 0x6c, 0xc1,
            0xf3, 0x0f, 0x7f, 0x02, 0xc3,
        ],
        &[&[0x1111_2222_3333_4444, 0x5555_6666_7777_8888, DESTINATION]],
        16,
        |arguments, _| [arguments[0].to_le_bytes(), arguments[1].to_le_bytes()].concat(),
    );
}

/// `movdqu xmm0, [rdi]; do { pshufd xmm0, xmm0, 0x4e } while (++ecx < esi);
/// movdqu [rdx], xmm0` swaps the halves once per iteration. The lanes the loop
/// reads are the loaded ones on entry: they used to be variables nothing had
/// assigned, and the loaded vector was never read.
#[test]
fn a_vector_updated_in_place_in_a_loop_starts_from_the_loaded_lanes() {
    check_x86_64(
        &[
            0xf3, 0x0f, 0x6f, 0x07, 0x31, 0xc9, 0x66, 0x0f, 0x70, 0xc0, 0x4e, 0xff, 0xc1, 0x39,
            0xf1, 0x72, 0xf5, 0xf3, 0x0f, 0x7f, 0x02, 0xc3,
        ],
        &[
            &[SOURCE, 1, DESTINATION],
            &[SOURCE, 2, DESTINATION],
            &[SOURCE, 5, DESTINATION],
        ],
        16,
        |arguments, source| {
            let mut out = source[..16].to_vec();
            if arguments[1] % 2 == 1 {
                out.rotate_left(8);
            }
            out
        },
    );
}

/// `movq; movhps; do { movhlps xmm1, xmm0; movlhps xmm0, xmm0;
/// movsd xmm0, xmm1 } while (++ecx < esi)`: the same swap through a second
/// register.
#[test]
fn a_vector_swapped_through_another_register_in_a_loop() {
    check_x86_64(
        &[
            0xf3, 0x0f, 0x7e, 0x07, 0x0f, 0x16, 0x47, 0x08, 0x31, 0xc9, 0x0f, 0x12, 0xc8, 0x0f,
            0x16, 0xc0, 0xf2, 0x0f, 0x10, 0xc1, 0xff, 0xc1, 0x39, 0xf1, 0x72, 0xf0, 0xf3, 0x0f,
            0x7f, 0x02, 0xc3,
        ],
        &[&[SOURCE, 1, DESTINATION], &[SOURCE, 2, DESTINATION]],
        16,
        |arguments, source| {
            let mut out = source[..16].to_vec();
            if arguments[1] % 2 == 1 {
                out.rotate_left(8);
            }
            out
        },
    );
}

/// The upper half is rewritten by a loop that may not run at all.
#[test]
fn a_half_written_in_a_loop_that_may_not_run() {
    check_x86_64(
        &[
            0xf3, 0x0f, 0x7e, 0x07, 0x0f, 0x16, 0x47, 0x08, 0x31, 0xc9, 0xeb, 0x06, 0x0f, 0x16,
            0x04, 0xcf, 0xff, 0xc1, 0x39, 0xf1, 0x72, 0xf6, 0xf3, 0x0f, 0x7f, 0x02, 0xc3,
        ],
        &[
            &[SOURCE, 0, DESTINATION],
            &[SOURCE, 1, DESTINATION],
            &[SOURCE, 3, DESTINATION],
        ],
        16,
        |arguments, source| {
            let upper = match arguments[1] {
                0 => &source[8..16],
                count => &source[8 * (count as usize - 1)..][..8],
            };
            [&source[..8], upper].concat()
        },
    );
}

/// `mov eax, [rdi]; mov ecx, esi; mov ah, cl; mov eax, eax; mov [rdx], rax`.
/// The single-definition rules skip `mov eax, eax`, so the byte written over
/// the loaded word has to be rebuilt where the register is read next.
#[test]
fn a_byte_written_before_a_self_move_is_kept() {
    check_x86_64(
        &[
            0x8b, 0x07, 0x89, 0xf1, 0x88, 0xcc, 0x89, 0xc0, 0x48, 0x89, 0x02, 0xc3,
        ],
        &[&[SOURCE, 0x5a, DESTINATION], &[SOURCE, 0x1ff, DESTINATION]],
        8,
        |arguments, source| {
            let word = dword(source) & !0xff00 | (arguments[1] as u32 & 0xff) << 8;
            u64::from(word).to_le_bytes().to_vec()
        },
    );
}

/// The upper bytes of R12D at the `cmovne` come from the caller or from an
/// earlier write, depending on the path, and only R12B is read afterwards.
/// The merge must not ask for the bytes nothing reads.
#[test]
fn bytes_nothing_reads_are_not_reported_unrecovered() {
    check_x86_64(
        &[
            0x41, 0x54, // push r12
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x04, // je 1f
            0x4c, 0x8b, 0x67, 0x08, // mov r12, qword ptr [rdi + 8]
            0x85, 0xf6, // 1: test esi, esi
            0x75, 0x11, // jne 3f
            0x48, 0x83, 0x3f, 0x00, // cmp qword ptr [rdi], 0
            0x41, 0x0f, 0x95, 0xc4, // setne r12b
            0x41, 0x0f, 0xb6, 0xc4, // 2: movzx eax, r12b
            0x89, 0x02, // mov dword ptr [rdx], eax
            0x41, 0x5c, // pop r12
            0xc3, // ret
            0x48, 0x83, 0x3f, 0x00, // 3: cmp qword ptr [rdi], 0
            0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
            0x41, 0x0f, 0x94, 0xc4, // sete r12b
            0x44, 0x0f, 0x45, 0xe0, // cmovne r12d, eax
            0xeb, 0xe4, // jmp 2b
        ],
        &[
            &[SOURCE, 0, DESTINATION, 0],
            &[SOURCE, 0, DESTINATION, 1],
            &[SOURCE, 1, DESTINATION, 0],
            &[SOURCE, 1, DESTINATION, 1],
        ],
        4,
        |arguments, _| {
            // The sample's first quadword is not zero.
            let stored: u32 = if arguments[1] == 0 { 1 } else { 7 };
            stored.to_le_bytes().to_vec()
        },
    );
}

/// `vmovdqu xmm0, [rdi]; pinsrq xmm0, rsi, 0; movdqu [rdx], xmm0`.
#[test]
fn a_vex_load_with_one_half_replaced_keeps_the_loaded_upper_half() {
    check_x86_64(
        &[
            0xc5, 0xfa, 0x6f, 0x07, 0x66, 0x48, 0x0f, 0x3a, 0x22, 0xc6, 0x00, 0xf3, 0x0f, 0x7f,
            0x02, 0xc3,
        ],
        &[&[SOURCE, 0x0102_0304_0506_0708, DESTINATION]],
        16,
        |arguments, source| [&arguments[1].to_le_bytes()[..], &source[8..16]].concat(),
    );
}

/// `mov eax, [rdi]; and ah, 0x0f; mov [rsi], eax`.
#[test]
fn a_byte_updated_inside_a_loaded_word_is_stored_in_its_place() {
    check_x86_64(
        &[0x8b, 0x07, 0x80, 0xe4, 0x0f, 0x89, 0x06, 0xc3],
        &[&[SOURCE, DESTINATION]],
        4,
        |_, source| (dword(source) & !0xf000).to_le_bytes().to_vec(),
    );
}

/// `mov ebx, [rdi]; mov ecx, esi; mov bh, cl; call f; mov eax, ebx;
/// mov [r12], rax`. The call keeps EBX, and so every byte of it: the upper
/// word was taken for clobbered, which left the read to the rules that follow
/// one definition, and the loaded word was never read.
#[test]
fn a_high_byte_written_before_a_call_survives_the_copy_after_it() {
    check_x86_64(
        &[
            0x53, 0x41, 0x54, 0x49, 0x89, 0xd4, 0x8b, 0x1f, 0x89, 0xf1, 0x88, 0xcf, 0xe8, 0xfb,
            0x00, 0x00, 0x00, 0x89, 0xd8, 0x49, 0x89, 0x04, 0x24, 0x41, 0x5c, 0x5b, 0xc3,
        ],
        &[&[SOURCE, 0x5a, DESTINATION], &[SOURCE, 0x1ff, DESTINATION]],
        8,
        |arguments, source| {
            let word = dword(source) & !0xff00 | (arguments[1] as u32 & 0xff) << 8;
            u64::from(word).to_le_bytes().to_vec()
        },
    );
}

/// `movq xmm6, [rdi]; movhps xmm6, [rdi+8]; pshuflw xmm0, xmm0, 0;
/// movups [rsi], xmm6`. A user operation replaces its output only, so the
/// halves written before it are still there.
#[test]
fn a_user_operation_replaces_only_its_output() {
    check_x86_64(
        &[
            0xf3, 0x0f, 0x7e, 0x37, 0x0f, 0x16, 0x77, 0x08, 0xf2, 0x0f, 0x70, 0xc0, 0x00, 0x0f,
            0x11, 0x36, 0xc3,
        ],
        &[&[SOURCE, DESTINATION]],
        16,
        |_, source| source[..16].to_vec(),
    );
}

/// `movq xmm0, [rdi]; movdqu xmm1, [rdi+16]; pshuflw xmm0, xmm0, 0x1b;
/// psubw xmm0, xmm1; movups [rsi], xmm0`. Each lane of the difference reads
/// the same lane of the user operation's result after the lanes below it were
/// written.
#[test]
fn the_lanes_of_a_user_operation_result_are_read_from_it() {
    check_x86_64(
        &[
            0xf3, 0x0f, 0x7e, 0x07, 0xf3, 0x0f, 0x6f, 0x4f, 0x10, 0xf2, 0x0f, 0x70, 0xc0, 0x1b,
            0x66, 0x0f, 0xf9, 0xc1, 0x0f, 0x11, 0x06, 0xc3,
        ],
        &[&[SOURCE, DESTINATION]],
        16,
        // The test's user operation gives zero.
        |_, source| {
            source[16..32]
                .chunks(2)
                .flat_map(|lane| {
                    u16::from_le_bytes([lane[0], lane[1]])
                        .wrapping_neg()
                        .to_le_bytes()
                })
                .collect()
        },
    );
}

/// `test rdx, rdx; je 1f; movups xmm0, [rsi]; movups [rdi], xmm0;
/// movups xmm0, [rsi+16]; movups [rdi+16], xmm0; 1: ret`. SLEIGH loads a
/// vector into a temporary and copies it lane by lane; each store is the value
/// loaded, not an assembly of its four lanes.
#[test]
fn a_vector_loaded_through_a_temporary_is_copied_whole() {
    let function = [
        0x48, 0x85, 0xd2, 0x74, 0x0e, 0x0f, 0x10, 0x06, 0x0f, 0x11, 0x07, 0x0f, 0x10, 0x46, 0x10,
        0x0f, 0x11, 0x47, 0x10, 0xc3,
    ];
    check_x86_64(&function, &[&[DESTINATION, SOURCE, 1]], 32, |_, source| {
        source[..32].to_vec()
    });
    let code = print_x86_64(&function).code;
    assert!(!code.contains(">>") && !code.contains('|'), "{code}");
}
