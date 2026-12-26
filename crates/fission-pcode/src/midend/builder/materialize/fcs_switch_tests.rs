//! FCS `switch` on the production builder: comparisons of one value in several
//! blocks come out as one `switch` where that is what they do, and either way
//! the emitted body returns what the original p-code returns.
use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, prepared_any, register};
use super::*;
use crate::midend::builder::materialize::test_support::{
    block_at, constant, op, pcode_function, test_options, varnode,
};
use fission_midend_structuring::fcs::host::{HostConfig, HostOutcome, structure_by_fcs_detailed};

/// A block: its address, its successors and its instructions.
type Block = (u64, Vec<u32>, Vec<Vec<PcodeOp>>);

/// The blocks as a function, their operations numbered in order.
fn function(blocks: Vec<Block>) -> PcodeFunction {
    let mut seq = 0..;
    let blocks = (0..).zip(blocks).map(|(index, (start, successors, code))| {
        let ops = code.concat().into_iter().zip(&mut seq);
        let ops = ops.map(|(o, seq)| op(seq, o.opcode, o.output, o.inputs));
        let mut block = block_at(start, index, ops.collect());
        block.successors = successors;
        block
    });
    pcode_function(blocks.collect())
}

fn rax() -> Varnode {
    register(0)
}

fn low_half(whole: Varnode) -> Varnode {
    Varnode { size: 4, ..whole }
}

fn goto(target: i64) -> Vec<PcodeOp> {
    vec![op(0, PcodeOpcode::Branch, None, vec![constant(target)])]
}

/// `eax = value`.
fn set_result(value: i64) -> Vec<PcodeOp> {
    let low = low_half(rax());
    let from = vec![Varnode::constant(value, 4)];
    vec![
        op(0, PcodeOpcode::Copy, Some(low.clone()), from),
        op(0, PcodeOpcode::IntZExt, Some(rax()), vec![low]),
    ]
}

/// `if (left <opcode> right) goto target`, on 32-bit values.
fn jump_if(opcode: PcodeOpcode, left: Varnode, right: Varnode, target: i64) -> Vec<PcodeOp> {
    let flag = varnode(0x900);
    vec![
        op(0, opcode, Some(flag.clone()), vec![left, right]),
        op(0, PcodeOpcode::CBranch, None, vec![constant(target), flag]),
    ]
}

fn ret() -> Vec<PcodeOp> {
    vec![op(0, PcodeOpcode::Return, None, vec![rax()])]
}

fn number(value: i64) -> Varnode {
    Varnode::constant(value, 4)
}

fn param() -> Varnode {
    low_half(register(PARAM_REG))
}

/// `if (param == value) goto target`.
fn jump_on(value: i64, target: i64) -> Vec<PcodeOp> {
    jump_if(PcodeOpcode::IntEqual, param(), number(value), target)
}

/// The labels of every `switch` in the body FCS emits, which must return what
/// the p-code does.
fn labels(pcode: &PcodeFunction) -> Vec<Vec<Vec<i64>>> {
    let options = test_options();
    let mut builder = prepared_any(pcode, &options);
    let outcome = structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("expected an emitted body, got {outcome:?}");
    };
    assert_body_matches_pcode(pcode, &body);
    let mut found = Vec::new();
    labels_in(&body, &mut found);
    found
}

fn labels_in(list: &[PreHirStmt], found: &mut Vec<Vec<Vec<i64>>>) {
    for stmt in list {
        match stmt {
            PreHirStmt::Switch { cases, default, .. } => {
                found.push(cases.iter().map(|case| case.values.clone()).collect());
                cases.iter().for_each(|case| labels_in(&case.body, found));
                labels_in(default, found);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                labels_in(then_body, found);
                labels_in(else_body, found);
            }
            _ => {}
        }
    }
}

/// `if (x == 1) 5; else if (x == 2) 6; else if (x == 4) 7; else 8`, and `end`
/// where the arms meet, at `0x8000`.
fn chain(end: Vec<Block>) -> PcodeFunction {
    let mut blocks = vec![
        (0x1000, vec![1, 4], vec![jump_on(1, 0x5000)]),
        (0x2000, vec![2, 5], vec![jump_on(2, 0x6000)]),
        (0x3000, vec![3, 6], vec![jump_on(4, 0x7000)]),
        (0x4000, vec![7], vec![set_result(8), goto(0x8000)]),
        (0x5000, vec![7], vec![set_result(5), goto(0x8000)]),
        (0x6000, vec![7], vec![set_result(6), goto(0x8000)]),
        (0x7000, vec![7], vec![set_result(7)]),
    ];
    blocks.extend(end);
    function(blocks)
}

#[test]
fn a_chain_of_comparisons_is_one_switch() {
    let end = vec![(0x8000, vec![8], vec![]), (0x9000, vec![], vec![ret()])];
    assert_eq!(labels(&chain(end)), [vec![vec![1], vec![2], vec![4]]]);
}

/// `x == 2`, then `x < 2` in front of the last two comparisons, one of which
/// is turned round.
#[test]
fn a_search_tree_is_one_switch() {
    let less = jump_if(PcodeOpcode::IntSLess, param(), number(2), 0x4800);
    let not_one = jump_if(PcodeOpcode::IntNotEqual, param(), number(1), 0x4000);
    let found = labels(&function(vec![
        (0x1000, vec![1, 6], vec![jump_on(2, 0x6000)]),
        (0x2000, vec![2, 4], vec![less]),
        (0x3000, vec![3, 7], vec![jump_on(4, 0x7000)]),
        (0x4000, vec![8], vec![set_result(8), goto(0x8000)]),
        (0x4800, vec![5, 3], vec![not_one]),
        (0x5000, vec![8], vec![set_result(5), goto(0x8000)]),
        (0x6000, vec![8], vec![set_result(6), goto(0x8000)]),
        (0x7000, vec![8], vec![set_result(7)]),
        (0x8000, vec![9], vec![]),
        (0x9000, vec![], vec![ret()]),
    ]));
    assert_eq!(found, [vec![vec![1], vec![2], vec![4]]]);
}

/// `ecx -= 1; if (ecx == 0) ..; ecx -= 1; if (ecx == 0) ..` compares what the
/// first subtraction leaves with 0 and 1, unless what the second leaves is
/// returned at the end.
#[test]
fn a_block_whose_value_is_read_stays() {
    let whole = || register(PARAM_REG);
    let less_one = || {
        let terms = vec![param(), number(-1)];
        vec![
            op(0, PcodeOpcode::IntAdd, Some(param()), terms),
            op(0, PcodeOpcode::IntZExt, Some(whole()), vec![param()]),
        ]
    };
    let blocks = |last| {
        vec![
            (0x1000, vec![1, 3], vec![less_one(), jump_on(0, 0x4000)]),
            (0x2000, vec![2, 4], vec![less_one(), jump_on(0, 0x5000)]),
            (0x3000, vec![5], vec![last, goto(0x6000)]),
            (0x4000, vec![5], vec![set_result(5), goto(0x6000)]),
            (0x5000, vec![5], vec![set_result(6)]),
            (0x6000, vec![6], vec![]),
            (0x7000, vec![], vec![ret()]),
        ]
    };
    let unused = labels(&function(blocks(set_result(8))));
    assert_eq!(unused, [vec![vec![0], vec![1]]]);
    let left = vec![op(0, PcodeOpcode::Copy, Some(rax()), vec![whole()])];
    assert!(labels(&function(blocks(left))).is_empty());
}

/// The arms go straight to one shared `return`: each returns its own value.
#[test]
fn each_case_into_a_shared_return_returns_its_own_value() {
    let end = vec![(0x8000, vec![], vec![ret()])];
    assert_eq!(labels(&chain(end)), [vec![vec![1], vec![2], vec![4]]]);
}

/// What FCS is told of a name's width, and for which declarations nothing.
#[test]
fn a_width_is_said_only_where_the_declaration_is_certain() {
    use fission_midend_structuring::StructuringHost;
    let int = |bits| NirType::Int {
        bits,
        signed: false,
    };
    let pointer = NirType::Ptr(Box::new(NirType::Unknown));
    let float = NirType::Float { bits: 32 };
    let cases = [
        (int(32), None, Some(32)),
        (pointer.clone(), None, Some(64)),
        (pointer, Some("LPRECT"), Some(64)),
        (int(32), Some("unsigned int"), Some(32)),
        (int(32), Some("uint8_t"), None),
        (int(32), Some("float"), None),
        (int(32), Some("SOME_ENUM"), None),
        (float, None, None),
        (NirType::Bool, None, None),
        (NirType::Unknown, None, None),
    ];
    let end = vec![(0x8000, vec![8], vec![]), (0x9000, vec![], vec![ret()])];
    let (pcode, options) = (chain(end), test_options());
    let mut builder = prepared_any(&pcode, &options);
    assert_eq!(StructuringHost::variable_bits(&builder, "named"), None);
    for (ty, surface, expected) in cases {
        let binding = PreHirBinding {
            name: "named".to_string(),
            ty: ty.clone(),
            surface_type_name: surface.map(str::to_string),
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        };
        builder.temps.insert("named".to_string(), binding.clone());
        let said = StructuringHost::variable_bits(&builder, "named");
        assert_eq!(said, expected, "{ty:?} {surface:?}");
        builder.params.insert(77, binding);
        let said = StructuringHost::variable_bits(&builder, "named");
        assert_eq!(said, None, "two declarations of {ty:?}");
        builder.params.remove(&77);
    }
    // A stack slot is not answered for, also when a temporary has its name.
    let slot = StackSlot {
        id: 0,
        name: "named".to_string(),
        ty: int(32),
        origin: NirBindingOrigin::StackOffset(-8),
        base: StackBase::Rbp,
    };
    builder.temps.get_mut("named").unwrap().ty = int(32);
    assert_eq!(StructuringHost::variable_bits(&builder, "named"), Some(32));
    builder.locals.insert(-8, slot);
    assert_eq!(StructuringHost::variable_bits(&builder, "named"), None);
}
