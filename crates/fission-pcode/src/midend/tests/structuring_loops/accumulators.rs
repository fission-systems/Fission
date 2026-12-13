//! Do-while loop accumulator checks and x86-64 ZExt passthrough naming.

use super::*;

/// Does the printed do-while body carry a running value? A straight-line
/// symbolic pass over the lines between `do {` and the first `} while`: every
/// `v = rhs;` / `v op= rhs;` gives `v` a value, a bare copy (through casts)
/// shares its source's value, anything else is a new value that reads the
/// current values of the variables on its right (and "a load" if it contains a
/// dereference). The body accumulates when a variable the return reads ends the
/// iteration holding a computed value that (a) depends on a load and (b) depends
/// on the entry value of a variable that ends the iteration holding that same
/// value, so the value is carried round the back edge under any names and
/// through any chain of copies. Text-based: mechanical evidence only.
fn loop_accumulates_a_load(code: &str, returned: &str) -> bool {
    struct Node {
        inputs: Vec<usize>,
        load: bool,
        entry_of: Option<String>,
    }
    fn words(text: &str) -> Vec<&str> {
        text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| {
                w.chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_')
            })
            .collect()
    }
    fn has_deref(rhs: &str) -> bool {
        let bytes = rhs.as_bytes();
        bytes.iter().enumerate().any(|(i, &b)| {
            b == b'*'
                && bytes
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphanumeric() || *n == b'_' || *n == b'(')
                && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b')'))
        })
    }
    /// `(uint)(x)`, `(uint)x`, `x` -> the bare identifier, if that is all it is.
    fn bare_copy(rhs: &str) -> Option<&str> {
        let mut rest = rhs.trim();
        loop {
            if let Some(inner) = rest.strip_prefix('(')
                && let Some(close) = inner.find(')')
            {
                let (head, tail) = (&inner[..close], inner[close + 1..].trim());
                if tail.is_empty() {
                    rest = head.trim();
                    continue;
                }
                if head
                    .chars()
                    .all(|c| c.is_alphanumeric() || " _*".contains(c))
                {
                    rest = tail;
                    continue;
                }
            }
            break;
        }
        (words(rest).len() == 1 && words(rest)[0] == rest).then_some(rest)
    }

    let Some((_, after)) = code.split_once("do {") else {
        return false;
    };
    let body = after.split("} while").next().unwrap_or(after);
    let mut nodes: Vec<Node> = Vec::new();
    let mut value: std::collections::BTreeMap<String, usize> = Default::default();
    fn current(
        nodes: &mut Vec<Node>,
        value: &mut std::collections::BTreeMap<String, usize>,
        name: &str,
    ) -> usize {
        *value.entry(name.to_string()).or_insert_with(|| {
            nodes.push(Node {
                inputs: vec![],
                load: false,
                entry_of: Some(name.to_string()),
            });
            nodes.len() - 1
        })
    }
    for line in body.lines().map(str::trim) {
        let Some(statement) = line.strip_suffix(';') else {
            continue;
        };
        let Some((lhs, rhs, compound)) = statement
            .split_once(" = ")
            .map(|(l, r)| (l, r, false))
            .or_else(|| {
                ["+=", "-=", "|=", "&=", "^=", "*=", "<<=", ">>="]
                    .iter()
                    .find_map(|op| {
                        statement
                            .split_once(&format!(" {op} "))
                            .map(|(l, r)| (l, r, true))
                    })
            })
        else {
            continue;
        };
        let lhs = lhs.trim();
        if words(lhs) != [lhs] {
            continue; // a store through a pointer, not a variable
        }
        let id = if !compound && let Some(source) = bare_copy(rhs) {
            current(&mut nodes, &mut value, source)
        } else {
            let mut inputs: Vec<usize> = words(rhs)
                .into_iter()
                .map(|w| current(&mut nodes, &mut value, w))
                .collect();
            if compound {
                inputs.push(current(&mut nodes, &mut value, lhs));
            }
            nodes.push(Node {
                inputs,
                load: has_deref(rhs),
                entry_of: None,
            });
            nodes.len() - 1
        };
        value.insert(lhs.to_string(), id);
    }
    let mut ends: Vec<(String, usize)> = value.into_iter().collect();
    ends.retain(|(_, id)| nodes[*id].entry_of.is_none());
    words(returned).into_iter().any(|name| {
        let Some((_, node)) = ends.iter().find(|(n, _)| n == name) else {
            return false;
        };
        let (mut load, mut entries) = (false, Vec::<&str>::new());
        let (mut stack, mut seen) = (vec![*node], std::collections::BTreeSet::new());
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            load |= nodes[at].load;
            if let Some(entry) = &nodes[at].entry_of {
                entries.push(entry);
            }
            stack.extend(&nodes[at].inputs);
        }
        load && ends
            .iter()
            .any(|(carrier, id)| id == node && entries.contains(&carrier.as_str()))
    })
}

#[test]
fn loop_accumulation_check_separates_accumulators_from_lookalikes() {
    let wrap = |pre: &str, body: &str, post: &str, ret: &str| {
        format!(
            "uint f(int * param_1, long long param_2)\n{{\n{pre}\n    do {{\n{body}\n    }} while (xVar6 != param_2);\n{post}\n    return {ret};\n}}\n"
        )
    };
    let pre = "    iVar5 = 0;\n    xVar6 = param_1;";
    let adv = "        xVar6 = (uint8_t *)(xVar6) + 4;";
    let acc = "        xVar4 = (unsigned long long)(uint)(iVar5 + *xVar6);";
    let cases: Vec<(&str, bool, String, &str)> = vec![
        (
            "head output",
            true,
            wrap(
                pre,
                &format!("{acc}\n        iVar5 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "origin/main bare accumulator",
            true,
            wrap(
                "    xVar0 = 0;",
                &format!("        xVar0 += *xVar6;\n{adv}"),
                "",
                "xVar0",
            ),
            "xVar0",
        ),
        (
            "self cycle",
            true,
            wrap(
                "    xVar4 = 0;",
                &format!("        xVar4 = (uint)(xVar4 + *xVar6);\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "three variable cycle",
            true,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (uint)(iVar5 + *xVar6);\n        iVar8 = xVar4;\n        iVar5 = iVar8;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "register named partner",
            true,
            wrap(
                "    rax = 0;",
                &format!("        xVar4 = (uint)(rax + *xVar6);\n        rax = xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M1 last element only",
            false,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (unsigned long long)(uint)(*xVar6);\n        iVar5 = (uint)xVar4;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M2 element dropped",
            false,
            wrap(
                pre,
                &format!(
                    "        xVar4 = (unsigned long long)(uint)(iVar5);\n        iVar5 = (uint)xVar4;\n{adv}"
                ),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M3 return reads the copy taken before the add",
            false,
            wrap(
                "    xVar4 = 0;",
                &format!("        iVar5 = (uint)xVar4;\n{acc}\n{adv}"),
                "",
                "iVar5",
            ),
            "iVar5",
        ),
        (
            "M5 accumulator reset inside the loop",
            false,
            wrap(
                "    xVar6 = param_1;",
                &format!("        iVar5 = 0;\n{acc}\n        iVar5 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M6 back copy to a dead name",
            false,
            wrap(
                pre,
                &format!("{acc}\n        iVar7 = (uint)xVar4;\n{adv}"),
                "",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
        (
            "M7 back copy after the loop",
            false,
            wrap(
                pre,
                &format!("{acc}\n{adv}"),
                "    iVar5 = (uint)xVar4;",
                "(uint)xVar4",
            ),
            "(uint)xVar4",
        ),
    ];
    for (name, accepted, code, returned) in cases {
        assert_eq!(
            loop_accumulates_a_load(&code, returned),
            accepted,
            "{name}:\n{code}"
        );
    }
}

/// Regression test: x86-64 loop accumulator ZExt passthrough look-through.
///
/// In x86-64, writing a 32-bit result (EAX) implicitly zero-extends into the 64-bit parent
/// (RAX). P-code represents this as two successive ops at sequential seq_nums:
///
/// ```text
///   EAX = IntAdd(EAX, tmp)   ; seq N     ← actual narrow accumulator def
///   RAX = IntZExt(EAX)       ; seq N+1   ← higher op_idx wins alias resolution without fix
/// ```
///
/// Without the two-layer fix, `lookup_def_site(EAX)` picks the `RAX=IntZExt` op (larger
/// op_idx), causing:
///   - Layer 1 (`binding.rs`): loop-carried name for the accumulator resolves to a stale
///     pre-loop snapshot temp ("xVar27") instead of "rax", so the body uses "xVar27 += ..."
///   - Layer 2 (`lower_expr.rs`): the return-value expression also resolves to that same
///     stale temp, producing "return xVar27" (stuck at the initial zero) instead of "return rax"
///
/// Invariant tested: when the def found by `lookup_def_site` for a narrow register is a
/// passthrough op (ZExt/SExt/Copy) whose sole input is exactly that narrow register, the
/// look-through scan backwards in the same block must find the actual narrow-register def
/// and return its materialized name rather than a snapshot of the wide alias.
///
/// CFG:
/// ```text
///   block_0 (0xa000): EAX = IntXor(EAX, EAX)=0; RAX = IntZExt(EAX); Branch → 0xa010
///   block_1 (0xa010): tmp = Load(RCX);
///                     EAX = IntAdd(EAX, tmp);  ← accumulate
///                     RAX = IntZExt(EAX);       ← x86-64 zero-extend artifact
///                     RCX = IntAdd(RCX, 4);
///                     cond = IntNotEqual(RCX, RDX);
///                     CBranch(→ 0xa010 if cond, fall-through → 0xa020)
///   block_2 (0xa020): Return  ← return value resolved from predecessor block_1
/// ```
#[test]
fn do_while_x86_zext_passthrough_accumulator_naming() {
    let tmp_load = uniq(0xA01, 4); // loaded dword from one array element
    let loop_cond = uniq(0xA02, 1); // loop-continue flag

    let func = PcodeFunction {
        blocks: vec![
            // block_0: init — EAX = 0 (XOR self), RAX = ZExt(EAX), Branch → loop body
            PcodeBasicBlock {
                index: 0,
                start_address: 0xA000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntXor,
                        address: 0xA000,
                        output: Some(reg(0x00, 4)), // EAX = EAX ^ EAX = 0
                        inputs: vec![reg(0x00, 4), reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0xA001,
                        output: Some(reg(0x00, 8)), // RAX = ZExt(EAX) — zero-extend artifact
                        inputs: vec![reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0xA002,
                        output: None,
                        inputs: vec![cst(0xA010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block_1: do-while body — EAX accumulates, ZExt follows, ptr advances, loop test
            PcodeBasicBlock {
                index: 1,
                start_address: 0xA010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0xA010,
                        output: Some(tmp_load.clone()), // tmp = *RCX (one array element)
                        inputs: vec![cst(0, 4), reg(0x08, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xA011,
                        output: Some(reg(0x00, 4)), // EAX += tmp
                        inputs: vec![reg(0x00, 4), tmp_load.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        // x86-64 zero-extend side-effect: higher seq_num than the EAX def
                        // above, so without the fix lookup_def_site returns this op for EAX
                        seq_num: 2,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0xA012,
                        output: Some(reg(0x00, 8)), // RAX = ZExt(EAX)
                        inputs: vec![reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0xA013,
                        output: Some(reg(0x08, 8)), // RCX += 4 (advance array pointer)
                        inputs: vec![reg(0x08, 8), cst(4, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntNotEqual,
                        address: 0xA014,
                        output: Some(loop_cond.clone()), // cond = (RCX != RDX/end)
                        inputs: vec![reg(0x08, 8), reg(0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::CBranch,
                        address: 0xA015,
                        output: None,
                        inputs: vec![cst(0xA010, 8), loop_cond.clone()], // back-edge if cond
                        asm_mnemonic: None,
                    },
                ],
            },
            // block_2: exit — return picks up accumulated EAX/RAX from predecessor
            PcodeBasicBlock {
                index: 2,
                start_address: 0xA020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0xA020,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "zext_accumulator_fn", 0xA000, &preview_options())
        .expect("preview render");

    // Primary invariant: the return must carry the accumulated loop value, not a
    // pre-loop snapshot that was stuck at the initial zero. `xor eax, eax` reads
    // nothing, so the accumulator is planned like any other storage and the
    // return may state the width it narrows to (`(uint)xVar4`).
    let returned = code
        .lines()
        .find_map(|line| line.trim().strip_prefix("return ")?.strip_suffix(';'))
        .unwrap_or_else(|| panic!("expected a return value: {code}"));
    assert_ne!(returned, "0", "stale zero returned: {code}");
    let returned_locals: Vec<&str> = returned
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| word.ends_with(|c: char| c.is_ascii_digit()) && word.contains("Var"))
        .collect();
    assert!(
        !returned_locals.is_empty(),
        "expected the accumulated value returned, got stale temp or zero: {code}"
    );

    // Secondary invariant (text-based, mechanical evidence): the loop body
    // carries a running value. See `loop_accumulates_a_load`. The bare
    // `acc += x` shape this test used to require is not needed: `xor eax, eax`
    // is planned as emitted storage now. (The presentation pass falls back to
    // the unpolished tree for that shape; see #2065.)
    assert!(
        loop_accumulates_a_load(&code, returned),
        "expected the returned value to be accumulated from a load across iterations: {code}"
    );
}
