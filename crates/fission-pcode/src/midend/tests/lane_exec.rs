//! Run what the builder printed and compare the memory it leaves behind.
//!
//! A test that looks for `|` and `<< 64` in the output passes with the halves
//! swapped, and cannot see a variable read before the path assigns it. These
//! tests evaluate the printed tree on concrete inputs: every byte stored has to
//! be the byte the machine code stores, and reading a variable nothing on the
//! path has assigned is an error.

use super::unrolled_remainder_loop::lift_x86_64;
use super::*;
use crate::midend::builder::in_forced_fcs_run;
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
    /// What the `return` that ran handed back, at its own width.
    returned: Option<Value>,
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
                HirStmt::Return(value, _) => {
                    if let Some(value) = value {
                        self.returned = Some(self.eval(value)?);
                    }
                    return Ok(Flow::Return);
                }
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
    fn execute(&self, arguments: &[u64], source: &[u8]) -> Machine {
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
            returned: None,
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
        machine
    }

    /// The value the function returns, converted to its return type.
    fn returned(&self, arguments: &[u64], source: &[u8]) -> u128 {
        let value = self.execute(arguments, source).returned;
        let value = value.unwrap_or_else(|| panic!("nothing is returned:\n{}", self.code));
        value.extended(bits_of(&self.function.return_type))
    }

    fn run(&self, arguments: &[u64], source: &[u8], size: u32) -> Vec<u8> {
        let machine = self.execute(arguments, source);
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

/// Eight little-endian bytes of `source`, from `at`.
fn qword(source: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(source[at..at + 8].try_into().expect("eight bytes"))
}

/// The bytes `mov [rdi], rax; mov [rdi+8], eax` leave.
fn whole_then_low(value: u64) -> Vec<u8> {
    [&value.to_le_bytes()[..], &value.to_le_bytes()[..4]].concat()
}

/// `test rcx, rcx; je 1f; mov [rdi+16], rax; 1: mov rax, [rsi];
/// test rdx, rdx; je 2f; mov r10, rdi; jmp 3f; 2: movabs rax, imm64;
/// 3: mov [rdi], rax; mov [rdi+8], eax; ret`.
///
/// The 32-bit read of `eax` splits `rax` into halves; the read of `rax` at
/// entry keeps SSA emission off it, so the join's variables come from the
/// phi of each half, whose operands are whole 64-bit writes.
#[test]
fn a_loaded_or_constant_register_split_into_halves_keeps_all_eight_bytes() {
    const OTHER: u64 = 0x1122_3344_5566_7788;
    let mut code = vec![
        0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x47, 0x10, 0x48, 0x8b, 0x06, 0x48, 0x85, 0xd2,
        0x74, 0x05, 0x49, 0x89, 0xfa, 0xeb, 0x0a, 0x48, 0xb8,
    ];
    code.extend(OTHER.to_le_bytes());
    code.extend([0x48, 0x89, 0x07, 0x89, 0x47, 0x08, 0xc3]);
    check_x86_64(
        &code,
        &[&[DESTINATION, SOURCE, 1, 0], &[DESTINATION, SOURCE, 0, 0]],
        12,
        |arguments, source| {
            whole_then_low(if arguments[2] != 0 {
                qword(source, 0)
            } else {
                OTHER
            })
        },
    );
}

/// `test rcx, rcx; je 1f; mov [rdi+16], rax; 1: mov rax, [rsi];
/// test rdx, rdx; je 2f; mov r10, rdi; jmp 3f; 2: mov rax, [rsi+8];
/// 3: mov [rdi+8], eax`, then whatever `tail` does with `rax`.
///
/// One load sits above the branch, so no predecessor of the join holds it.
fn two_loads_joined_below_one_of_them(tail: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x47, 0x10, 0x48, 0x8b, 0x06, 0x48, 0x85, 0xd2,
        0x74, 0x05, 0x49, 0x89, 0xfa, 0xeb, 0x04, 0x48, 0x8b, 0x46, 0x08, 0x89, 0x47, 0x08,
    ];
    code.extend_from_slice(tail);
    code
}

/// `mov [rdi], rax; ret`.
#[test]
fn one_of_two_loads_split_into_halves_keeps_all_eight_bytes() {
    check_x86_64(
        &two_loads_joined_below_one_of_them(&[0x48, 0x89, 0x07, 0xc3]),
        &[&[DESTINATION, SOURCE, 0, 0], &[DESTINATION, SOURCE, 1, 0]],
        12,
        |arguments, source| whole_then_low(qword(source, if arguments[2] != 0 { 0 } else { 8 })),
    );
}

/// `mov [rdi], rax; ret` with `rax` still in place at the `ret`: the value
/// returned is the whole register.
#[test]
fn a_split_join_is_returned_whole() {
    let printed = print_x86_64(&two_loads_joined_below_one_of_them(&[
        0x48, 0x89, 0x07, 0xc3,
    ]));
    let source = sample();
    for flag in [0, 1] {
        assert_eq!(
            printed.returned(&[DESTINATION, SOURCE, flag, 0], &source),
            u128::from(qword(&source, if flag != 0 { 0 } else { 8 })),
            "{}",
            printed.code
        );
    }
}

/// `mov r13, rdi; test rcx, rcx; je 1f; mov [rdi+16], rbx; 1: mov rbx, [rsi];
/// test rdx, rdx; je 2f; mov r10, rdi; jmp 3f; 2: mov rbx, [rsi+8];
/// 3: call helper; mov [r13+8], ebx; mov [r13], rbx; ret`. The call keeps
/// `rbx`.
#[test]
fn a_split_join_of_a_callee_saved_register_is_whole_after_a_call() {
    check_x86_64(
        &[
            0x49, 0x89, 0xfd, 0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x5f, 0x10, 0x48, 0x8b,
            0x1e, 0x48, 0x85, 0xd2, 0x74, 0x05, 0x49, 0x89, 0xfa, 0xeb, 0x04, 0x48, 0x8b, 0x5e,
            0x08, 0xe8, 0x00, 0x01, 0x00, 0x00, 0x41, 0x89, 0x5d, 0x08, 0x49, 0x89, 0x5d, 0x00,
            0xc3,
        ],
        &[&[DESTINATION, SOURCE, 0, 0], &[DESTINATION, SOURCE, 1, 0]],
        12,
        |arguments, source| whole_then_low(qword(source, if arguments[2] != 0 { 0 } else { 8 })),
    );
}

/// `shr rax, 32; mov [rdi], rax; ret`: the read is of the upper half.
#[test]
fn the_upper_half_of_a_split_join_holds_the_upper_bytes() {
    check_x86_64(
        &two_loads_joined_below_one_of_them(&[0x48, 0xc1, 0xe8, 0x20, 0x48, 0x89, 0x07, 0xc3]),
        &[&[DESTINATION, SOURCE, 0, 0], &[DESTINATION, SOURCE, 1, 0]],
        12,
        |arguments, source| {
            let value = qword(source, if arguments[2] != 0 { 0 } else { 8 });
            [&(value >> 32).to_le_bytes()[..], &value.to_le_bytes()[..4]].concat()
        },
    );
}

/// `add rax, 1; mov [rdi], rax; ret`: the joined value is updated in place.
#[test]
fn an_update_of_a_split_join_starts_from_all_eight_bytes() {
    check_x86_64(
        &two_loads_joined_below_one_of_them(&[0x48, 0x83, 0xc0, 0x01, 0x48, 0x89, 0x07, 0xc3]),
        &[&[DESTINATION, SOURCE, 0, 0], &[DESTINATION, SOURCE, 1, 0]],
        12,
        |arguments, source| {
            let value = qword(source, if arguments[2] != 0 { 0 } else { 8 });
            [
                &value.wrapping_add(1).to_le_bytes()[..],
                &value.to_le_bytes()[..4],
            ]
            .concat()
        },
    );
}

/// `mov r12, [rsi+8]; test rcx, rcx; je 1f; mov [rdi+16], rax; 1: mov rax, r12;
/// test rdx, rdx; je 2f; sub eax, 1; 2: mov [rdi+8], eax; mov [rdi], rax; ret`.
///
/// Control. The 32-bit result has bit 31 set (0xa27d5832) and the machine
/// zeroes the upper half: a join widened from a signed 32-bit expression
/// stores 0xffffffff there.
#[test]
fn a_32_bit_write_joined_with_a_whole_register_zeroes_the_upper_half() {
    check_x86_64(
        &[
            0x4c, 0x8b, 0x66, 0x08, 0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x47, 0x10, 0x4c,
            0x89, 0xe0, 0x48, 0x85, 0xd2, 0x74, 0x03, 0x83, 0xe8, 0x01, 0x89, 0x47, 0x08, 0x48,
            0x89, 0x07, 0xc3,
        ],
        &[&[DESTINATION, SOURCE, 1, 0]],
        12,
        |_, source| {
            let low = (qword(source, 8) as u32).wrapping_sub(1);
            assert!(low >> 31 == 1, "the case needs bit 31 set");
            whole_then_low(u64::from(low))
        },
    );
}

/// `test rcx, rcx; je 1f; mov [rdi+16], rax; 1: mov rax, [rsi];
/// test rdx, rdx; je 2f; sub eax, 0x7f000000; 2: mov [rdi+8], eax;
/// mov [rdi], rax; ret`.
///
/// Control. One edge computes its value, and bit 31 of the result is set. A
/// computed value is not taken as the whole register: as a signed 32-bit
/// expression it would store 0xffffffff in the upper half.
#[test]
fn a_32_bit_result_computed_on_one_edge_is_not_sign_extended() {
    check_x86_64(
        &[
            0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x47, 0x10, 0x48, 0x8b, 0x06, 0x48, 0x85,
            0xd2, 0x74, 0x05, 0x2d, 0x00, 0x00, 0x00, 0x7f, 0x89, 0x47, 0x08, 0x48, 0x89, 0x07,
            0xc3,
        ],
        &[&[DESTINATION, SOURCE, 1, 0]],
        12,
        |_, source| {
            let low = (qword(source, 0) as u32).wrapping_sub(0x7f00_0000);
            assert!(low >> 31 == 1, "the case needs bit 31 set");
            whole_then_low(u64::from(low))
        },
    );
}

/// Control. `mov r13, [rsi+8]; test rcx, rcx; je 1f; mov [rdi+16], rax;
/// 1: mov rax, [rsi]; test rdx, rdx; je 2f; add rax, r13; 2: mov [rdi+8], eax;
/// test rdx, rdx; je 3f; mov [rdi], rax; 3: ret`.
///
/// The later block reads the register the guarded `add` wrote. A join variable
/// that takes over that write's name must not leave the later read with the
/// loaded value.
#[test]
fn a_guarded_update_reaches_the_whole_read_after_the_join() {
    check_x86_64(
        &[
            0x4c, 0x8b, 0x6e, 0x08, 0x48, 0x85, 0xc9, 0x74, 0x04, 0x48, 0x89, 0x47, 0x10, 0x48,
            0x8b, 0x06, 0x48, 0x85, 0xd2, 0x74, 0x03, 0x4c, 0x01, 0xe8, 0x89, 0x47, 0x08, 0x48,
            0x85, 0xd2, 0x74, 0x03, 0x48, 0x89, 0x07, 0xc3,
        ],
        &[&[DESTINATION, SOURCE, 1, 0]],
        12,
        |_, source| whole_then_low(qword(source, 0).wrapping_add(qword(source, 8))),
    );
}

/// `mov r13, rdi; mov r14, rcx; mov r12, rsi; mov rsi, [r12]; test rdx, rdx;
/// je 2f; mov r10, rdi; jmp 3f; 2: mov rsi, [r12+8]; call helper; 3:`, then
/// whatever `join` does with `rsi`.
///
/// `rsi` is also the second parameter. The callee leaves it alone, as a local
/// callee may under `-fipa-ra`. A call on one edge makes the merge rules name
/// the lower half of the join after the parameter.
fn two_loads_joined_in_a_parameter_register(join: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x49, 0x89, 0xfd, 0x49, 0x89, 0xce, 0x49, 0x89, 0xf4, 0x49, 0x8b, 0x34, 0x24, 0x48, 0x85,
        0xd2, 0x74, 0x05, 0x49, 0x89, 0xfa, 0xeb, 0x0a, 0x49, 0x8b, 0x74, 0x24, 0x08, 0xe8, 0x00,
        0x01, 0x00, 0x00,
    ];
    code.extend_from_slice(join);
    code
}

/// `mov [r13+8], esi; mov [r13+16], rsi; test r14, r14; je 4f; mov [r13], rsi;
/// 4: ret`: a block after the join reads the whole register.
#[test]
fn a_split_join_held_by_a_parameter_is_whole_after_the_join() {
    check_x86_64(
        &two_loads_joined_in_a_parameter_register(&[
            0x41, 0x89, 0x75, 0x08, 0x49, 0x89, 0x75, 0x10, 0x4d, 0x85, 0xf6, 0x74, 0x04, 0x49,
            0x89, 0x75, 0x00, 0xc3,
        ]),
        &[&[DESTINATION, SOURCE, 0, 1], &[DESTINATION, SOURCE, 1, 1]],
        12,
        |arguments, source| whole_then_low(qword(source, if arguments[2] != 0 { 0 } else { 8 })),
    );
}

/// `mov [r13+8], rsi; mov r9d, esi; mov [r13], r9; test r14, r14; je 4f;
/// mov [r13+16], rsi; 4: ret`: the join block reads the whole register and its
/// zero-extended lower half, and a later block the whole register.
///
/// The parameter's variable is eight bytes wide, so it must not stand for the
/// lower half.
#[test]
fn a_parameter_held_split_join_keeps_its_lower_half_apart() {
    check_x86_64(
        &two_loads_joined_in_a_parameter_register(&[
            0x49, 0x89, 0x75, 0x08, 0x41, 0x89, 0xf1, 0x4d, 0x89, 0x4d, 0x00, 0x4d, 0x85, 0xf6,
            0x74, 0x04, 0x49, 0x89, 0x75, 0x10, 0xc3,
        ]),
        &[&[DESTINATION, SOURCE, 0, 1], &[DESTINATION, SOURCE, 1, 1]],
        24,
        |arguments, source| {
            let value = qword(source, if arguments[2] != 0 { 0 } else { 8 });
            [u64::from(value as u32), value, value]
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect()
        },
    );
}

/// `mov [rdi], rax; test rdx, rdx; je 4f; mov r9d, eax; mov [rdi], r9;
/// 4: ret` after the join.
///
/// Control. The same read where the lower half has a four-byte variable of its
/// own.
#[test]
fn the_lower_half_of_a_split_join_is_read_alone_after_the_join() {
    check_x86_64(
        &two_loads_joined_below_one_of_them(&[
            0x48, 0x89, 0x07, 0x48, 0x85, 0xd2, 0x74, 0x06, 0x41, 0x89, 0xc1, 0x4c, 0x89, 0x0f,
            0xc3,
        ]),
        &[&[DESTINATION, SOURCE, 0, 0], &[DESTINATION, SOURCE, 1, 0]],
        12,
        |arguments, source| {
            if arguments[2] != 0 {
                let low = u64::from(qword(source, 0) as u32);
                [&low.to_le_bytes()[..], &low.to_le_bytes()[..4]].concat()
            } else {
                whole_then_low(qword(source, 8))
            }
        },
    );
}

/// `mov [r13+8], rsi; mov [r13], rsi; test r14, r14; je 4f; mov r9d, esi;
/// shr r9d, 31; mov [r13], r9; 4: ret`: a block after the join reads the lower
/// half of the register the parameter holds.
///
/// The parameter's variable holds all eight bytes, so the read has to narrow it
/// before anything is computed from it.
#[test]
fn a_later_half_read_of_a_parameter_held_split_join_is_narrowed() {
    check_x86_64(
        &two_loads_joined_in_a_parameter_register(&[
            0x49, 0x89, 0x75, 0x08, 0x49, 0x89, 0x75, 0x00, 0x4d, 0x85, 0xf6, 0x74, 0x0b, 0x41,
            0x89, 0xf1, 0x41, 0xc1, 0xe9, 0x1f, 0x4d, 0x89, 0x4d, 0x00, 0xc3,
        ]),
        &[
            &[DESTINATION, SOURCE, 0, 0],
            &[DESTINATION, SOURCE, 1, 0],
            &[DESTINATION, SOURCE, 0, 1],
            &[DESTINATION, SOURCE, 1, 1],
        ],
        16,
        |arguments, source| {
            let value = qword(source, if arguments[2] != 0 { 0 } else { 8 });
            let first = if arguments[3] != 0 {
                u64::from(value as u32 >> 31)
            } else {
                value
            };
            [first.to_le_bytes(), value.to_le_bytes()].concat()
        },
    );
}

/// `mov r13, rdi; mov r14, rcx; mov r12, rsi; lea rbx, [rsi+8]; test rdx, rdx;
/// mov rsi, [r12]; je 2f; jmp 3f; 2: mov rsi, [r12+8]; call helper;
/// 3: mov [r13+8], esi; mov [r13], rsi; test r14, r14; je 4f; mov r9, [rbx];
/// mov [r13+8], r9; 4: ret`.
///
/// `rbx` is derived from the entry value of the parameter, which the statement
/// that gives it the joined value replaces. FCS repairs such a read only if it
/// knows where the parameter is assigned.
#[test]
fn an_entry_derived_read_survives_a_parameter_held_split_join_in_fcs() {
    if !in_forced_fcs_run(concat!(
        module_path!(),
        "::an_entry_derived_read_survives_a_parameter_held_split_join_in_fcs"
    )) {
        return;
    }
    check_x86_64(
        &[
            0x49, 0x89, 0xfd, 0x49, 0x89, 0xce, 0x49, 0x89, 0xf4, 0x48, 0x8d, 0x5e, 0x08, 0x48,
            0x85, 0xd2, 0x49, 0x8b, 0x34, 0x24, 0x74, 0x02, 0xeb, 0x0a, 0x49, 0x8b, 0x74, 0x24,
            0x08, 0xe8, 0x00, 0x01, 0x00, 0x00, 0x41, 0x89, 0x75, 0x08, 0x49, 0x89, 0x75, 0x00,
            0x4d, 0x85, 0xf6, 0x74, 0x07, 0x4c, 0x8b, 0x0b, 0x4d, 0x89, 0x4d, 0x08, 0xc3,
        ],
        &[&[DESTINATION, SOURCE, 0, 1], &[DESTINATION, SOURCE, 1, 1]],
        16,
        |arguments, source| {
            let value = qword(source, if arguments[2] != 0 { 0 } else { 8 });
            [value.to_le_bytes(), qword(source, 8).to_le_bytes()].concat()
        },
    );
}
