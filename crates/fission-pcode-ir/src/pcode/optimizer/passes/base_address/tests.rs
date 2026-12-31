use super::*;

const REGISTER: u64 = RUST_SLEIGH_REGISTER_SPACE_ID;
const UNIQUE: u64 = RUST_SLEIGH_UNIQUE_SPACE_ID;

/// The instruction that assigns the base, and the table it leads to.
const ASSIGN: u64 = 0x1000;
const TABLE: i64 = 0x4000;
const GLOBAL: u64 = 0x4010;

/// Registers a call keeps, the one it returns in and one it may change.
const KEPT: u64 = 0x0c;
const RESULT: u64 = 0x00;
const SCRATCH: u64 = 0x04;
const OTHER: u64 = 0x18;

fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn reg(offset: u64) -> Varnode {
    vn(REGISTER, offset, 4)
}

fn temp(offset: u64) -> Varnode {
    vn(UNIQUE, offset, 4)
}

fn global() -> Varnode {
    vn(RAM_SPACE_ID, GLOBAL, 4)
}

fn imm(value: i64) -> Varnode {
    Varnode::constant(value, 4)
}

fn op(address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn copy(address: u64, output: Varnode, input: Varnode) -> PcodeOp {
    op(address, PcodeOpcode::Copy, Some(output), vec![input])
}

fn add(address: u64, output: Varnode, a: Varnode, b: Varnode) -> PcodeOp {
    op(address, PcodeOpcode::IntAdd, Some(output), vec![a, b])
}

fn load(address: u64, output: Varnode, from: Varnode) -> PcodeOp {
    let space = Varnode::constant(RAM_SPACE_ID as i64, 4);
    op(address, PcodeOpcode::Load, Some(output), vec![space, from])
}

fn store(address: u64, to: Varnode, value: Varnode) -> PcodeOp {
    let space = Varnode::constant(RAM_SPACE_ID as i64, 4);
    op(address, PcodeOpcode::Store, None, vec![space, to, value])
}

fn call(address: u64) -> PcodeOp {
    let target = vn(RAM_SPACE_ID, 0x2000, 4);
    op(address, PcodeOpcode::Call, None, vec![target])
}

fn branch(address: u64, target: u64) -> PcodeOp {
    let target = vn(RAM_SPACE_ID, target, 4);
    op(address, PcodeOpcode::Branch, None, vec![target])
}

/// A branch on a flag nothing here knows.
fn branch_if(address: u64, target: Varnode) -> PcodeOp {
    let flag = vn(REGISTER, 0x206, 1);
    op(address, PcodeOpcode::CBranch, None, vec![target, flag])
}

fn ret(address: u64) -> PcodeOp {
    op(address, PcodeOpcode::Return, None, vec![reg(0x284)])
}

/// `base = after the call; base += distance`, as the thunk's caller has it.
fn assign(base: u64) -> Vec<PcodeOp> {
    vec![
        copy(ASSIGN, reg(base), imm(0x1005)),
        add(0x1005, reg(base), reg(base), imm(TABLE - 0x1005)),
    ]
}

/// `out = *(base + 0x10)`, through a temporary.
fn load_global(address: u64, out: u64, base: u64) -> Vec<PcodeOp> {
    vec![
        add(address, temp(0x6900), reg(base), imm(0x10)),
        load(address, reg(out), temp(0x6900)),
    ]
}

/// The blocks in address order, their ops numbered in sequence.
fn function(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let mut numbers = 0..;
    let block = |(index, mut ops): (usize, Vec<PcodeOp>)| {
        for op in &mut ops {
            op.seq_num = numbers.next().expect("number");
        }
        PcodeBasicBlock {
            index: index as u32,
            start_address: ops[0].address,
            successors: Vec::new(),
            ops,
        }
    };
    PcodeFunction {
        blocks: blocks.into_iter().enumerate().map(block).collect(),
    }
}

fn resolve(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let calls = CallRegisters {
        preserved: &[KEPT, OTHER],
        result: Some((RESULT, 4)),
    };
    let mapped = |address| (0x4000..0x5000).contains(&address);
    let mut function = function(blocks);
    resolve_base_addresses(&mut function, &BTreeSet::from([ASSIGN]), calls, &mapped);
    function
}

/// The last op at `address`, without its number.
fn at(function: &PcodeFunction, address: u64) -> PcodeOp {
    let mut ops = function.blocks.iter().flat_map(|block| &block.ops);
    let last = ops.rfind(|op| op.address == address).expect("op");
    PcodeOp {
        seq_num: 0,
        ..last.clone()
    }
}

fn straight(ops: Vec<PcodeOp>) -> PcodeFunction {
    let mut block = assign(KEPT);
    block.extend(ops);
    block.push(ret(0x1f00));
    resolve(vec![block])
}

/// A load and a store of one variable name it the same way: they are the
/// accesses the lifter gives in code that is not position-independent.
#[test]
fn an_access_through_the_base_is_one_of_the_global() {
    let mut ops = load_global(0x1010, SCRATCH, KEPT);
    ops.push(add(0x1016, temp(0x6900), reg(KEPT), imm(0x10)));
    ops.push(store(0x1016, temp(0x6900), reg(OTHER)));
    let resolved = straight(ops);
    assert_eq!(at(&resolved, 0x1010), copy(0x1010, reg(SCRATCH), global()));
    assert_eq!(at(&resolved, 0x1016), copy(0x1016, global(), reg(OTHER)));
}

#[test]
fn an_unmapped_address_stays_a_load() {
    let far = add(0x1010, temp(0x6900), reg(KEPT), imm(0x8000));
    let resolved = straight(vec![far, load(0x1010, reg(SCRATCH), temp(0x6900))]);
    assert_eq!(
        at(&resolved, 0x1010),
        load(0x1010, reg(SCRATCH), imm(0xc000))
    );
}

/// `lea` computes an address: it can go anywhere a constant can.
#[test]
fn a_computed_address_is_a_constant() {
    let resolved = straight(vec![
        add(0x1010, reg(SCRATCH), reg(KEPT), imm(0x10)),
        store(0x1016, reg(0x10), reg(SCRATCH)),
        add(0x101a, reg(OTHER), reg(SCRATCH), reg(OTHER)),
    ]);
    let address = imm(GLOBAL as i64);
    assert_eq!(
        at(&resolved, 0x1010),
        copy(0x1010, reg(SCRATCH), address.clone())
    );
    assert_eq!(
        at(&resolved, 0x1016),
        store(0x1016, reg(0x10), address.clone())
    );
    assert_eq!(
        at(&resolved, 0x101a),
        add(0x101a, reg(OTHER), address, reg(OTHER))
    );
}

/// A constant that is not an address takes part in one.
#[test]
fn a_distance_in_a_register_is_part_of_the_address() {
    let resolved = straight(vec![
        copy(0x1010, reg(SCRATCH), imm(0x10)),
        add(0x1015, reg(SCRATCH), reg(SCRATCH), reg(KEPT)),
        load(0x1018, reg(OTHER), reg(SCRATCH)),
    ]);
    assert_eq!(at(&resolved, 0x1010), copy(0x1010, reg(SCRATCH), imm(0x10)));
    assert_eq!(at(&resolved, 0x1018), copy(0x1018, reg(OTHER), global()));
}

/// `table + index`: the sum is not known, the table is.
#[test]
fn a_sum_with_an_unknown_keeps_its_shape() {
    let sum = |base| add(0x1010, reg(SCRATCH), base, reg(OTHER));
    let resolved = straight(vec![sum(reg(KEPT))]);
    assert_eq!(at(&resolved, 0x1010), sum(imm(TABLE)));
}

/// Bytes that are not the whole base are not followed, and are left as read.
#[test]
fn a_part_of_the_base_is_not_the_base() {
    let low_byte = vn(REGISTER, KEPT, 1);
    let partial = copy(0x1010, vn(REGISTER, SCRATCH, 1), low_byte.clone());
    assert_eq!(at(&straight(vec![partial.clone()]), 0x1010), partial);
    let access = load_global(0x1012, SCRATCH, KEPT);
    let mut mixed = vec![copy(0x1010, low_byte, Varnode::constant(1, 1))];
    mixed.extend(access.clone());
    assert_eq!(at(&straight(mixed), 0x1012), access[1]);
}

/// A user-defined op changes what it is said to, and a system call its result.
#[test]
fn a_userop_keeps_every_register_but_the_result() {
    let after = |base: u64| {
        let mut ops = vec![
            copy(0x100b, reg(base), reg(KEPT)),
            op(0x1010, PcodeOpcode::CallOther, None, vec![imm(0x2c)]),
        ];
        ops.extend(load_global(0x1012, OTHER, base));
        straight(ops)
    };
    let resolved = after(SCRATCH);
    assert_eq!(at(&resolved, 0x1012), copy(0x1012, reg(OTHER), global()));
    let access = load_global(0x1012, OTHER, RESULT);
    assert_eq!(at(&after(RESULT), 0x1012), access[1]);
}

#[test]
fn a_call_keeps_only_the_registers_its_convention_does() {
    let mut kept = vec![call(0x1010)];
    kept.extend(load_global(0x1015, SCRATCH, KEPT));
    let resolved = straight(kept);
    assert_eq!(at(&resolved, 0x1015), copy(0x1015, reg(SCRATCH), global()));

    // The callee may have changed it, or not.
    let unresolved = load(0x1015, reg(OTHER), temp(0x6900));
    let mut scratch = vec![copy(0x100b, reg(SCRATCH), reg(KEPT)), call(0x1010)];
    scratch.extend(load_global(0x1015, OTHER, SCRATCH));
    assert_eq!(at(&straight(scratch), 0x1015), unresolved);

    let mut result = vec![copy(0x100b, reg(RESULT), reg(KEPT)), call(0x1010)];
    result.extend(load_global(0x1015, OTHER, RESULT));
    assert_eq!(at(&straight(result), 0x1015), unresolved);
}

/// `if (..) { other = base } use(other)`: the base on one path only.
#[test]
fn a_register_that_is_the_base_on_one_path_is_not_followed() {
    let blocks = |last: Vec<PcodeOp>| {
        let mut entry = assign(KEPT);
        entry.push(branch_if(0x1010, vn(RAM_SPACE_ID, 0x1020, 4)));
        let mut last = last;
        last.push(ret(0x1f00));
        vec![entry, vec![copy(0x1012, reg(OTHER), reg(KEPT))], last]
    };
    let access = load_global(0x1020, SCRATCH, OTHER);
    let resolved = resolve(blocks(access.clone()));
    assert_eq!(at(&resolved, 0x1020), access[1]);
    let resolved = resolve(blocks(load_global(0x1020, SCRATCH, KEPT)));
    assert_eq!(at(&resolved, 0x1020), copy(0x1020, reg(SCRATCH), global()));
}

/// `p = array; do { *p; p += 4 } while (..)`: the address is a constant only
/// on the first trip.
#[test]
fn an_address_a_loop_changes_is_not_a_constant_in_it() {
    let mut entry = assign(KEPT);
    entry.push(add(0x1010, reg(OTHER), reg(KEPT), imm(0x10)));
    let mut body = vec![load(0x1020, reg(SCRATCH), reg(OTHER))];
    body.extend(load_global(0x1022, RESULT, KEPT));
    body.push(add(0x1026, reg(OTHER), reg(OTHER), imm(4)));
    body.push(branch_if(0x1029, vn(RAM_SPACE_ID, 0x1020, 4)));
    let expected = body.clone();
    let resolved = resolve(vec![entry, body, vec![ret(0x1f00)]]);
    assert_eq!(at(&resolved, 0x1020), expected[0]);
    assert_eq!(at(&resolved, 0x1022), copy(0x1022, reg(RESULT), global()));
    assert_eq!(at(&resolved, 0x1026), expected[3]);
}

/// A conditional move writes its destination or leaves it, and nothing else.
#[test]
fn a_conditional_move_changes_its_destination_only() {
    // To the op after the move.
    let skip = Varnode::constant(2, 4);
    let conditional = |destination: u64| {
        vec![
            branch_if(0x1010, skip.clone()),
            copy(0x1010, reg(destination), reg(0x08)),
        ]
    };
    let mut other = conditional(OTHER);
    other.extend(load_global(0x1013, SCRATCH, KEPT));
    let resolved = straight(other);
    assert_eq!(at(&resolved, 0x1013), copy(0x1013, reg(SCRATCH), global()));

    let access = load_global(0x1013, SCRATCH, KEPT);
    let mut base = conditional(KEPT);
    base.extend(access.clone());
    assert_eq!(at(&straight(base), 0x1013), access[1]);
}

/// Nothing says what a register holds in a block no edge leads to, a landing
/// pad for one, or after it.
#[test]
fn a_block_no_edge_leads_to_starts_with_nothing_known() {
    let access = |address| load_global(address, SCRATCH, KEPT);
    let mut entry = assign(KEPT);
    entry.extend(access(0x100b));
    entry.push(branch(0x1010, 0x1f00));
    let mut pad = access(0x1020);
    pad.push(branch(0x1026, 0x1f00));
    let mut last = access(0x1f00);
    last.push(ret(0x1f06));
    let resolved = resolve(vec![entry, pad, last]);
    assert_eq!(at(&resolved, 0x100b), copy(0x100b, reg(SCRATCH), global()));
    assert_eq!(at(&resolved, 0x1020), access(0x1020)[1]);
    assert_eq!(at(&resolved, 0x1f00), access(0x1f00)[1]);
}
