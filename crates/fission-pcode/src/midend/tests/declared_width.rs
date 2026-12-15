use super::*;
use fission_midend_prehir::{PreHirFunction, PreHirLValue, PreHirStmt};
use fission_sleigh::runtime::{RuntimeSleighFrontend, build_cfg_blocks};
use std::collections::{BTreeMap, BTreeSet};

/// `int count_down(int n)` as `clang 18.1.3 -O2` (x86-64 ELF) emits it: the
/// sum of `i * i` below `n`, closed-form. `add edi, -2; imul rdi, rcx;
/// shr rdi, 1` multiplies and shifts the zero-extended 32-bit `edi` at 64
/// bits.
const COUNT_DOWN: [u8; 36] = [
    0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x7e, 0x18, 0x8d, 0x4f, 0xff, 0x89, 0xc8, 0x0f, 0xaf, 0xc1,
    0x01, 0xf8, 0x83, 0xc7, 0xfe, 0x48, 0x0f, 0xaf, 0xf9, 0x48, 0xd1, 0xef, 0x29, 0xf8, 0x5d, 0xc3,
    0x31, 0xc0, 0x5d, 0xc3,
];

fn lift_x86_64(code: &[u8], base: u64) -> PcodeFunction {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86:LE:64:default").expect("x86-64 runtime");
    let (mut ops, mut lengths, mut addresses) = (Vec::new(), BTreeMap::new(), Vec::new());
    let mut at = 0usize;
    while at < code.len() {
        let address = base + at as u64;
        let (lifted, length) = frontend
            .decode_and_lift_with_len(&code[at..], address)
            .unwrap_or_else(|e| panic!("lift at {at:#x}: {e}"));
        addresses.push(address);
        lengths.insert(address, length as u64);
        ops.extend(lifted);
        at += length as usize;
    }
    let blocks = build_cfg_blocks(
        base,
        &addresses,
        &lengths,
        ops,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    );
    PcodeFunction { blocks }
}

/// Every assignment to a declared local whose right-hand side is an integer
/// wider than the local's declared integer type.
fn narrowing_assignments(func: &PreHirFunction) -> Vec<String> {
    fn walk(
        stmts: &[PreHirStmt],
        declared: &BTreeMap<&str, u32>,
        out: &mut Vec<String>,
        name: &str,
    ) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(lhs),
                    rhs,
                    ..
                } => {
                    if let (Some(&bits), NirType::Int { bits: rhs_bits, .. }) = (
                        declared.get(lhs.as_str()),
                        fission_midend_prehir::util::expr_type(rhs),
                    ) && bits < rhs_bits
                    {
                        out.push(format!(
                            "{name}: `{lhs}` is declared {bits} bits wide and is assigned a \
                             {rhs_bits}-bit value: {rhs:?}"
                        ));
                    }
                }
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. } => walk(body, declared, out, name),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    walk(then_body, declared, out, name);
                    walk(else_body, declared, out, name);
                }
                _ => {}
            }
        }
    }
    let declared: BTreeMap<&str, u32> = func
        .locals
        .iter()
        .filter_map(|local| match &local.ty {
            NirType::Int { bits, .. } => Some((local.name.as_str(), *bits)),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    walk(&func.body, &declared, &mut out, &func.name);
    out
}

/// #2115: `add edi, -2` names the register's 32-bit value, and the 64-bit
/// `imul rdi, rcx` / `shr rdi, 1` that follow wrote the same name. A local
/// keeps the type its first definition gave it, so the evaluator truncated the
/// 64-bit product and the shifted value to 32 bits at each assignment, where
/// the machine keeps all 64.
#[test]
fn a_local_is_declared_as_wide_as_every_value_assigned_to_it() {
    let pcode = lift_x86_64(&COUNT_DOWN, 0x100050);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    let raw =
        build_raw_hir(&pcode, "count_down", 0x100050, &options, None, None).expect("raw build");
    let narrowed = narrowing_assignments(&raw);
    assert!(
        narrowed.is_empty(),
        "a definition is wider than the local it is stored in:\n{}\n{raw:#?}",
        narrowed.join("\n")
    );
}

/// `long long neg_call(long long x) { touch(); return -x; }` as `clang 18
/// -O0` (x86-64 ELF) emits it: `call touch; xor eax, eax; sub rax, [rbp-8]`.
/// The 32-bit zero idiom writes `eax` (zero-extending into `rax`) and the
/// 64-bit `sub` that follows writes `rax`, the return value.
const NEG_CALL: [u8; 29] = [
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7d, 0xf8, 0xe8, 0xbf, 0xff, 0xff,
    0xff, 0x31, 0xc0, 0x48, 0x2b, 0x45, 0xf8, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3,
];

/// #2145: the zero idiom's 32-bit definition named the return register, the
/// 64-bit `sub` wrote the same name, and the name kept the first definition's
/// `int`: the printed function returned `-x` truncated to 32 bits.
#[test]
fn a_zero_idiom_does_not_narrow_the_wide_value_written_after_it() {
    let pcode = lift_x86_64(&NEG_CALL, 0x201190);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    let raw = build_raw_hir(&pcode, "neg_call", 0x201190, &options, None, None).expect("raw build");
    let narrowed = narrowing_assignments(&raw);
    assert!(
        narrowed.is_empty(),
        "a definition is wider than the local it is stored in:\n{}\n{raw:#?}",
        narrowed.join("\n")
    );
}
