//! Issue #2060: a register read at a join sees the last write on every path.
//!
//! Every fixture uses ARM32 `lr` (a register scalar-SSA emission declines
//! because the prologue pushes it), scratch varnodes in
//! `RUST_SLEIGH_UNIQUE_SPACE_ID`, and the `movw`/`movt` p-code shape. The
//! tests assert on names found in the output, never on a particular name.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::join_web::{
    JoinWebDecline, JoinWebRepairFailure, JoinWebSeed, unassigned_temp_reads,
};
use crate::midend::builder::materialize::test_support::test_options;
use crate::midend::support::LoweringSite;
use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

const LR: u64 = 0x58;

fn reg(offset: u64) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn mk(
    seq: u32,
    address: u64,
    opcode: PcodeOpcode,
    out: Option<Varnode>,
    ins: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output: out,
        inputs: ins,
        asm_mnemonic: None,
    }
}

fn blk(index: u32, start: u64, successors: Vec<u32>, ops: Vec<PcodeOp>) -> PcodeBasicBlock {
    PcodeBasicBlock {
        index,
        start_address: start,
        successors,
        ops,
    }
}

/// `movw reg,#lo; movt reg,#hi`: the second write reads the first only
/// through scratch lanes, so it takes a fresh temporary.
fn movw_movt(base: u64, target: Varnode, lo: i64, hi: i64) -> Vec<PcodeOp> {
    let seq = (base & 0xfff) as u32;
    vec![
        mk(
            seq,
            base,
            PcodeOpcode::IntZExt,
            Some(target.clone()),
            vec![Varnode::constant(lo, 2)],
        ),
        mk(
            seq + 1,
            base + 4,
            PcodeOpcode::IntZExt,
            Some(uniq(0x100 + base, 4)),
            vec![Varnode::constant(hi, 2)],
        ),
        mk(
            seq + 2,
            base + 4,
            PcodeOpcode::IntLeft,
            Some(uniq(0x110 + base, 4)),
            vec![uniq(0x100 + base, 4), Varnode::constant(16, 4)],
        ),
        mk(
            seq + 3,
            base + 4,
            PcodeOpcode::IntAnd,
            Some(uniq(0x120 + base, 4)),
            vec![target.clone(), Varnode::constant(0xffff, 4)],
        ),
        mk(
            seq + 4,
            base + 4,
            PcodeOpcode::IntOr,
            Some(target),
            vec![uniq(0x110 + base, 4), uniq(0x120 + base, 4)],
        ),
    ]
}

fn branch(seq: u32, address: u64, target: u64) -> PcodeOp {
    mk(
        seq,
        address,
        PcodeOpcode::Branch,
        None,
        vec![Varnode::constant(target as i64, 8)],
    )
}

fn cbranch(seq: u32, address: u64, target: u64, cond: Varnode) -> PcodeOp {
    mk(
        seq,
        address,
        PcodeOpcode::CBranch,
        None,
        vec![Varnode::constant(target as i64, 8), cond],
    )
}

/// `push {lr}`: the prologue reads the register's entry value.
fn push_lr_then_branch(cond_target: u64) -> Vec<PcodeOp> {
    vec![
        mk(
            40,
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 8), uniq(0x910, 8), reg(LR)],
        ),
        mk(
            41,
            0x1000,
            PcodeOpcode::IntEqual,
            Some(uniq(0x900, 1)),
            vec![uniq(0x920, 4), Varnode::constant(0, 4)],
        ),
        cbranch(42, 0x1000, cond_target, uniq(0x900, 1)),
    ]
}

fn load_into(seq: u32, address: u64, target: Varnode, source: u64) -> PcodeOp {
    mk(
        seq,
        address,
        PcodeOpcode::Load,
        Some(target),
        vec![Varnode::constant(3, 8), uniq(source, 4)],
    )
}

/// The join: a store of `reg(LR)` and a return.
fn join_block(index: u32, start: u64) -> PcodeBasicBlock {
    blk(
        index,
        start,
        Vec::new(),
        vec![
            mk(
                0x30 + index,
                start,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), uniq(0x930, 8), reg(LR)],
            ),
            mk(
                0x31 + index,
                start + 4,
                PcodeOpcode::Return,
                None,
                vec![Varnode::constant(0, 4)],
            ),
        ],
    )
}

fn options() -> MlilPreviewOptions {
    let mut options = test_options();
    options.calling_convention = CallingConvention::Arm32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "ELF".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options
}

fn render(pcode: &PcodeFunction) -> String {
    crate::midend::render_mlil_preview(pcode, "join_web", 0x1000, &options()).expect("render")
}

/// The first lowering (`main`'s behavior) and the final build of one function.
struct Runs {
    first: PreHirFunction,
    last: PreHirFunction,
    first_builder_webs: Vec<crate::midend::builder::join_web::JoinWeb>,
    stats: crate::midend::builder::telemetry::MaterializationTelemetry,
    first_stats: crate::midend::builder::telemetry::MaterializationTelemetry,
}

fn runs(pcode: &PcodeFunction) -> Runs {
    let options = options();
    let mut first = PreviewBuilder::new_with_binary(pcode, &options, None, None);
    let first_hir = first
        .build_hir_pass("join_web", 0x1000)
        .expect("first pass");
    let mut last = PreviewBuilder::new_with_binary(pcode, &options, None, None);
    let last_hir = last.build_hir("join_web", 0x1000).expect("final pass");
    Runs {
        first: first_hir,
        last: last_hir,
        first_builder_webs: first.join_web.webs.clone(),
        stats: last.telemetry.materialization.clone(),
        first_stats: first.telemetry.materialization.clone(),
    }
}

/// The name stored at the join: `*(...) = X;` is the only store whose value
/// is a bare name.
fn stored_name(code: &str) -> String {
    code.lines()
        .filter_map(|line| {
            let line = line.trim();
            let value = line.strip_suffix(';')?.rsplit_once(" = ")?.1.to_string();
            (line.starts_with('*') && value.chars().all(|c| c.is_alphanumeric() || c == '_'))
                .then_some(value)
        })
        .last()
        .unwrap_or_else(|| panic!("no store of a bare name in:\n{code}"))
}

fn assigns(code: &str, name: &str, value: u32) -> bool {
    [
        format!("{name} = {value};"),
        format!("{name} = {value:#x};"),
        format!("{name} = {:#x};", value),
    ]
    .iter()
    .any(|needle| code.contains(needle.as_str()))
        || code.contains(&format!("{name} = {};", i64::from(value)))
}

/// Two arms reached through nested conditionals, so the join is not a
/// diamond the expression builder can fold into a select. The register is
/// pushed by the prologue, so SSA emission declines it.
///
/// ```text
/// b0 (push lr) -> b3 | b1      b1 -> b4 | b2 (return)
/// b3: arm A -> J               b4: arm B -> J          b5 = J (reads lr)
/// ```
fn nested_arms(arm_a: Vec<PcodeOp>, arm_b: Vec<PcodeOp>) -> PcodeFunction {
    let mut entry = push_lr_then_branch(0x3000);
    entry.truncate(3);
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 3], entry),
            blk(
                1,
                0x1100,
                vec![2, 4],
                vec![
                    mk(
                        0x50,
                        0x1100,
                        PcodeOpcode::IntEqual,
                        Some(uniq(0x908, 1)),
                        vec![uniq(0x928, 4), Varnode::constant(1, 4)],
                    ),
                    cbranch(0x51, 0x1100, 0x4000, uniq(0x908, 1)),
                ],
            ),
            blk(
                2,
                0x1200,
                Vec::new(),
                vec![mk(
                    0x52,
                    0x1200,
                    PcodeOpcode::Return,
                    None,
                    vec![Varnode::constant(0, 4)],
                )],
            ),
            blk(3, 0x3000, vec![5], arm_a),
            blk(4, 0x4000, vec![5], arm_b),
            join_block(5, 0x6000),
        ],
    }
}

fn movw_movt_then_join(base: u64, lo: i64, hi: i64) -> Vec<PcodeOp> {
    let mut ops = movw_movt(base, reg(LR), lo, hi);
    ops.push(branch(0x60 + (base & 0xff) as u32, base + 8, 0x6000));
    ops
}

fn two_nested_movw_movt_arms() -> PcodeFunction {
    nested_arms(
        movw_movt_then_join(0x3000, 0x4530, 6),
        movw_movt_then_join(0x4000, 0x1111, 7),
    )
}

#[test]
fn same_block_register_redefinition_reaches_a_join_reader() {
    let code = render(&two_nested_movw_movt_arms());
    let name = stored_name(&code);
    // The reader sees each arm's value (0x64530, 0x71111) under one name, and
    // no arm leaves a movw half as the value at the join.
    for value in [0x64530_u32, 0x71111] {
        assert!(
            assigns(&code, &name, value),
            "the join reader `{name}` misses an arm's last write {value:#x}:\n{code}"
        );
    }
    for half in [0x4530_u32, 0x1111] {
        assert!(
            !assigns(&code, &name, half),
            "a movw half {half:#x} is not a value at the join:\n{code}"
        );
    }
    // No unassigned read: the stored name is written on both arms.
    let writes = code
        .lines()
        .filter(|line| line.trim_start().starts_with(&format!("{name} = ")))
        .count();
    assert!(
        writes >= 2,
        "`{name}` is written on every arm, found {writes}:\n{code}"
    );
}

#[test]
fn the_rebuild_changes_the_output_and_is_counted() {
    let runs = runs(&two_nested_movw_movt_arms());
    assert_ne!(runs.first, runs.last, "the rebuild must differ from main");
    assert_eq!(runs.first_stats.join_web_inconsistent_count, 1);
    assert_eq!(runs.stats.join_web_repaired_count, 1);
    assert_eq!(runs.stats.join_web_repaired_function_count, 1);
    assert_eq!(runs.stats.join_web_offsite_change_count, 0);
    assert_eq!(runs.stats.join_web_declined_validation_count, 0);
}

/// Three predecessors; the join precedes the last write in block order, and
/// the last arm reaches it through an intermediate block.
fn three_arm_join_before_last_write() -> PcodeFunction {
    let mut entry = push_lr_then_branch(0x4000);
    entry.truncate(3);
    let mut arm_a = movw_movt(0x1004, reg(LR), 0x4530, 6);
    arm_a.push(branch(0x60, 0x100c, 0x3000));
    let mut arm_c = movw_movt(0x5000, reg(LR), 0x1111, 7);
    arm_c.push(branch(0x61, 0x5008, 0x3000));
    // Block order is lowering order: the join (2) precedes arm C (6).
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 3], entry),
            blk(1, 0x1004, vec![2], arm_a),
            join_block(2, 0x3000),
            blk(
                3,
                0x4000,
                vec![4, 5],
                vec![
                    mk(
                        50,
                        0x4000,
                        PcodeOpcode::IntEqual,
                        Some(uniq(0x908, 1)),
                        vec![uniq(0x928, 4), Varnode::constant(1, 4)],
                    ),
                    cbranch(51, 0x4000, 0x4400, uniq(0x908, 1)),
                ],
            ),
            blk(4, 0x4200, vec![6], vec![branch(23, 0x4200, 0x5000)]),
            blk(
                5,
                0x4400,
                vec![2],
                vec![
                    load_into(21, 0x4400, reg(LR), 0x944),
                    branch(22, 0x4404, 0x3000),
                ],
            ),
            blk(6, 0x5000, vec![2], arm_c),
        ],
    }
}

#[test]
fn a_three_predecessor_join_lowered_before_its_last_write_reads_every_last_write() {
    let code = render(&three_arm_join_before_last_write());
    let name = stored_name(&code);
    for value in [0x64530_u32, 0x71111] {
        assert!(
            assigns(&code, &name, value),
            "the join reader `{name}` misses the arm writing {value:#x}:\n{code}"
        );
    }
    for half in [0x4530_u32, 0x1111] {
        assert!(
            !assigns(&code, &name, half),
            "a movw half {half:#x} is not a value at the join:\n{code}"
        );
    }
}

/// The same shape with a single write that dominates the join: one value
/// reaches every reader, there is no phi, and the names cannot disagree.
fn one_dominating_write() -> PcodeFunction {
    let mut pcode = nested_arms(
        vec![branch(11, 0x3000, 0x6000)],
        vec![branch(13, 0x4000, 0x6000)],
    );
    pcode.blocks[0].ops.insert(
        2,
        mk(
            10,
            0x1000,
            PcodeOpcode::IntZExt,
            Some(reg(LR)),
            vec![Varnode::constant(0x4530, 2)],
        ),
    );
    pcode
}

#[test]
fn negative_control_one_dominating_write_is_left_byte_equal() {
    let runs = runs(&one_dominating_write());
    assert_eq!(
        runs.first, runs.last,
        "nothing to repair, output must equal main"
    );
    assert_eq!(runs.first_stats.join_web_inconsistent_count, 0);
    assert_eq!(runs.stats.join_web_repaired_count, 0);
}

fn assert_declined(pcode: &PcodeFunction, reason: JoinWebDecline) {
    let runs = runs(pcode);
    assert_eq!(
        runs.first, runs.last,
        "a declined web must leave the output equal to main"
    );
    assert!(
        runs.first_builder_webs
            .iter()
            .any(|web| web.decline == Some(reason)),
        "expected a web declined for {reason:?}, found {:?}",
        runs.first_builder_webs
            .iter()
            .map(|web| web.decline)
            .collect::<Vec<_>>()
    );
    assert_eq!(runs.stats.join_web_repaired_count, 0);
}

#[test]
fn declined_entry_value_a_path_reaches_the_join_with_the_entry_value() {
    let pcode = nested_arms(
        movw_movt_then_join(0x3000, 0x4530, 6),
        vec![branch(0x62, 0x4000, 0x6000)],
    );
    assert_declined(&pcode, JoinWebDecline::EntryValue);
}

#[test]
fn declined_loop_head_the_phi_is_a_loop_header() {
    let mut pre = movw_movt(0x1004, reg(LR), 0x4530, 6);
    pre.push(branch(0x60, 0x100c, 0x2000));
    let mut latch = movw_movt(0x3000, reg(LR), 0x1111, 7);
    latch.push(branch(0x61, 0x3008, 0x2000));
    let mut entry = push_lr_then_branch(0x1004);
    entry.truncate(2);
    entry.push(branch(0x43, 0x1000, 0x1004));
    let header = blk(
        2,
        0x2000,
        vec![3, 4],
        vec![
            mk(
                0x70,
                0x2000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), uniq(0x930, 8), reg(LR)],
            ),
            mk(
                0x71,
                0x2000,
                PcodeOpcode::IntEqual,
                Some(uniq(0x909, 1)),
                vec![uniq(0x929, 4), Varnode::constant(2, 4)],
            ),
            cbranch(0x72, 0x2004, 0x4000, uniq(0x909, 1)),
        ],
    );
    let pcode = PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1], entry),
            blk(1, 0x1004, vec![2], pre),
            header,
            blk(3, 0x3000, vec![2], latch),
            blk(
                4,
                0x4000,
                Vec::new(),
                vec![mk(
                    0x73,
                    0x4000,
                    PcodeOpcode::Return,
                    None,
                    vec![Varnode::constant(0, 4)],
                )],
            ),
        ],
    };
    assert_declined(&pcode, JoinWebDecline::LoopHead);
}

#[test]
fn declined_guarded_write_a_leaf_is_inside_a_same_block_forward_skip() {
    // `it eq; movw.eq lr,#..`: the write is skipped by a branch to a later
    // instruction of the same block.
    let mut arm = vec![
        mk(
            0x63,
            0x3000,
            PcodeOpcode::IntEqual,
            Some(uniq(0x90a, 1)),
            vec![uniq(0x92a, 4), Varnode::constant(3, 4)],
        ),
        cbranch(0x62, 0x3000, 0x3010, uniq(0x90a, 1)),
    ];
    let mut write = movw_movt(0x3004, reg(LR), 0x4530, 6);
    for op in &mut write {
        op.address = 0x3008;
    }
    arm.extend(write);
    arm.push(branch(0x60, 0x3010, 0x6000));
    let pcode = nested_arms(arm, movw_movt_then_join(0x4000, 0x1111, 7));
    assert_declined(&pcode, JoinWebDecline::GuardedWrite);
}

#[test]
fn declined_partial_width_a_leaf_is_not_one_full_width_piece() {
    // One arm writes eight bytes starting at the register, covering it and its
    // neighbour: the write is two pieces of the register's storage.
    let wide = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: LR,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let mut arm = movw_movt(0x3000, reg(LR), 0x4530, 6);
    arm.push(mk(
        0x64,
        0x3010,
        PcodeOpcode::Load,
        Some(wide),
        vec![Varnode::constant(3, 8), uniq(0x950, 4)],
    ));
    arm.push(branch(0x60, 0x3014, 0x6000));
    let pcode = nested_arms(arm, movw_movt_then_join(0x4000, 0x1111, 7));
    assert_declined(&pcode, JoinWebDecline::PartialWidth);
}

#[test]
fn declined_edge_copy_a_phi_operand_is_not_coalesced_with_its_output() {
    // Scalar SSA coalesces every phi operand of one storage in practice; make
    // one operand a different high variable and the web must be declined:
    // naming it would need a copy on an edge, and no statement may be added.
    let pcode = three_arm_join_before_last_write();
    let options = options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    builder
        .build_hir_pass("join_web", 0x1000)
        .expect("first pass");
    let web = builder
        .join_web
        .webs
        .first()
        .cloned()
        .expect("a flagged web");
    assert_eq!(web.decline, None);
    let ssa = std::rc::Rc::make_mut(&mut builder.scalar_ssa);
    let other = fission_midend_core::ir::SsaHighVariableId(u32::MAX);
    let leaf = web.leaves[0];
    ssa.value_high_variables[leaf.0 as usize] = other;
    let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
    let graph = crate::midend::builder::join_web::JoinWebGraph::new(&ssa);
    let phis: std::collections::BTreeSet<_> = web.phis.iter().copied().collect();
    let leaves: std::collections::BTreeSet<_> = web.leaves.iter().copied().collect();
    assert_eq!(
        builder.join_web_decline_reason(web.storage, &phis, &leaves, false, &web.readers, &graph),
        Some(JoinWebDecline::EdgeCopy)
    );
}

/// A definition (`uniq = lr + 4`) sits at the first join of the web, a later
/// arm writes the web again, and the second join reads both. Builder lowering
/// names the cross-block scratch, so no re-evaluation happens in this fixture:
/// the test supplies the recorded re-evaluation the guard must refuse.
fn reevaluated_across_a_later_write() -> PcodeFunction {
    let mut entry = push_lr_then_branch(0x2000);
    entry.truncate(3);
    let mut arm_a = movw_movt(0x1004, reg(LR), 0x4530, 6);
    arm_a.push(branch(0x60, 0x100c, 0x3000));
    let mut later = movw_movt(0x4000, reg(LR), 0x1111, 7);
    later.push(branch(0x61, 0x4008, 0x5000));
    let second_join = blk(
        6,
        0x5000,
        Vec::new(),
        vec![
            mk(
                0x80,
                0x5000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), uniq(0x930, 8), uniq(0x960, 4)],
            ),
            mk(
                0x81,
                0x5000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), uniq(0x938, 8), reg(LR)],
            ),
            mk(
                0x82,
                0x5004,
                PcodeOpcode::Return,
                None,
                vec![Varnode::constant(0, 4)],
            ),
        ],
    );
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 2], entry),
            blk(1, 0x1004, vec![3], arm_a),
            blk(
                2,
                0x2000,
                vec![3],
                vec![load_into(20, 0x2000, reg(LR), 0x940)],
            ),
            blk(
                3,
                0x3000,
                vec![4, 5],
                vec![
                    mk(
                        0x70,
                        0x3000,
                        PcodeOpcode::IntAdd,
                        Some(uniq(0x960, 4)),
                        vec![reg(LR), Varnode::constant(4, 4)],
                    ),
                    mk(
                        0x71,
                        0x3004,
                        PcodeOpcode::IntEqual,
                        Some(uniq(0x90b, 1)),
                        vec![uniq(0x92b, 4), Varnode::constant(5, 4)],
                    ),
                    cbranch(0x72, 0x3004, 0x4800, uniq(0x90b, 1)),
                ],
            ),
            blk(4, 0x4000, vec![6], later),
            blk(5, 0x4800, vec![6], vec![branch(0x74, 0x4800, 0x5000)]),
            second_join,
        ],
    }
}

#[test]
fn declined_reevaluation_a_definition_reading_the_web_crosses_a_later_write() {
    let pcode = reevaluated_across_a_later_write();
    let options = options();
    let mut first = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    first
        .build_hir_pass("join_web", 0x1000)
        .expect("first pass");
    let seed = first.join_web.repair.take().expect("a repairable web");
    let mut fresh = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    fresh.join_web.seed = Some(std::rc::Rc::new(seed.clone()));
    fresh.build_hir_pass("join_web", 0x1000).expect("rebuild");
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Ok(()),
        "the rebuild is valid until a re-evaluation is recorded"
    );
    // A read at the first join (block 3), placed at the second join
    // (block 6): the later arm's write (block 4) lies between them.
    let site = |block_idx, op_idx| Some(LoweringSite { block_idx, op_idx });
    let placement = |read, placed| crate::midend::builder::join_web::JoinWebPlacement {
        read,
        placed,
        web: 0,
    };
    fresh
        .join_web
        .placements
        .push(placement(site(3, 0), site(6, 1)));
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(crate::midend::builder::join_web::JoinWebRepairFailure::Reevaluation)
    );
    // Control: a read and its placement inside the second join have no write
    // of the web between them.
    fresh.join_web.placements.clear();
    fresh
        .join_web
        .placements
        .push(placement(site(6, 0), site(6, 1)));
    assert_eq!(fresh.validate_join_web_repair(&seed), Ok(()));
}

/// The two-arm join of `two_nested_movw_movt_arms`, followed by an
/// accumulating loop on the same register:
///
/// ```text
/// J (b5, reads lr) -> H (b6) -> L (b7: lr = lr + 1) -> H | X (b8: return)
/// ```
///
/// The join's phi is an operand of the loop head's phi. The loop-carried
/// owner names the head and the accumulator, so a web that renamed only the
/// join's writes would leave the head reading a name nothing assigns.
fn exit_join_of_an_accumulating_loop() -> PcodeFunction {
    let mut pcode = two_nested_movw_movt_arms();
    pcode.blocks[5] = blk(
        5,
        0x6000,
        vec![6],
        vec![
            mk(
                0x30,
                0x6000,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), uniq(0x930, 8), reg(LR)],
            ),
            branch(0x31, 0x6004, 0x7000),
        ],
    );
    pcode.blocks.push(blk(
        6,
        0x7000,
        vec![7, 8],
        vec![
            mk(
                0x70,
                0x7000,
                PcodeOpcode::IntEqual,
                Some(uniq(0x909, 1)),
                vec![uniq(0x929, 4), Varnode::constant(2, 4)],
            ),
            cbranch(0x71, 0x7004, 0x9000, uniq(0x909, 1)),
        ],
    ));
    pcode.blocks.push(blk(
        7,
        0x8000,
        vec![6],
        vec![
            mk(
                0x80,
                0x8000,
                PcodeOpcode::IntAdd,
                Some(reg(LR)),
                vec![reg(LR), Varnode::constant(1, 4)],
            ),
            branch(0x81, 0x8004, 0x7000),
        ],
    ));
    pcode.blocks.push(blk(
        8,
        0x9000,
        Vec::new(),
        vec![mk(
            0x90,
            0x9000,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 4)],
        )],
    ));
    pcode
}

#[test]
fn declined_loop_head_a_leaf_is_shared_with_a_loop_head_phi_outside_the_web() {
    // The reader is the join, not the loop head: the head's phi is reached
    // only through the class's closure under use.
    assert_declined(
        &exit_join_of_an_accumulating_loop(),
        JoinWebDecline::LoopHead,
    );
}

/// The two-arm join of `two_nested_movw_movt_arms`, whose reader is a call
/// argument: `r0 = lr; call f`. The argument is recovered at the call, an
/// operation that does not read the web's register.
fn join_reader_is_a_call_argument() -> PcodeFunction {
    let mut pcode = two_nested_movw_movt_arms();
    pcode.blocks[5] = blk(
        5,
        0x6000,
        Vec::new(),
        vec![
            mk(
                0x30,
                0x6000,
                PcodeOpcode::Copy,
                Some(reg(0x20)),
                vec![reg(LR)],
            ),
            mk(
                0x31,
                0x6004,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x7000, 4)],
            ),
            mk(
                0x32,
                0x6008,
                PcodeOpcode::Return,
                None,
                vec![Varnode::constant(0, 4)],
            ),
        ],
    );
    pcode
}

/// The rebuild of `pcode`, stopped after its first pass: the builder, the
/// first lowering's seed and the validation input.
fn rebuilt_builder(pcode: &PcodeFunction) -> (PreviewBuilder<'static>, JoinWebSeed) {
    let options: &'static MlilPreviewOptions = Box::leak(Box::new(options()));
    let pcode: &'static PcodeFunction = Box::leak(Box::new(pcode.clone()));
    let mut first = PreviewBuilder::new_with_binary(pcode, options, None, None);
    first
        .build_hir_pass("join_web", 0x1000)
        .expect("first pass");
    let seed = first.join_web.repair.take().expect("a repairable web");
    let mut fresh = PreviewBuilder::new_with_binary(pcode, options, None, None);
    fresh.join_web.seed = Some(std::rc::Rc::new(seed.clone()));
    fresh.build_hir_pass("join_web", 0x1000).expect("rebuild");
    (fresh, seed)
}

#[test]
fn a_read_of_a_web_value_under_another_name_discards_the_rebuild() {
    // Independent of the four fallback sites: whatever produced the read, a
    // web value lowered under a name the readers used before the repair is a
    // leak, and one leak discards the rebuild.
    let (mut fresh, seed) = rebuilt_builder(&two_nested_movw_movt_arms());
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Ok(()),
        "the untouched rebuild validates"
    );
    let reader = fresh.join_web.applied[0].clone();
    let site = LoweringSite {
        block_idx: 5,
        op_idx: 0,
    };
    fresh.current_lowering_site = Some(site);
    let own_name = Ok(PreHirExpr::Var(reader.name.clone()));
    fresh.note_join_web_read_result(&reg(LR), &own_name);
    assert!(
        fresh.join_web.leaks.is_empty(),
        "the web's own name is no leak"
    );
    let hardware = Ok(PreHirExpr::Var(
        reader
            .reader_names
            .iter()
            .next()
            .cloned()
            .expect("a reader name"),
    ));
    fresh.note_join_web_read_result(&reg(LR), &hardware);
    assert_eq!(fresh.join_web.leaks.len(), 1, "the hardware name is a leak");
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Validation),
        "a leaked read discards the rebuild"
    );
}

#[test]
fn a_synthetic_read_of_the_web_register_under_a_reader_name_is_a_leak() {
    // A read at a site whose operation does not read the register (a call
    // argument recovered at the call) has no SSA value; it may still be a
    // web value, so it must not come out as the register's old name.
    let (mut fresh, _) = rebuilt_builder(&two_nested_movw_movt_arms());
    let reader = fresh.join_web.applied[0].clone();
    // Block 5, op 1 is the return: it does not read `lr`.
    fresh.current_lowering_site = Some(LoweringSite {
        block_idx: 5,
        op_idx: 1,
    });
    let hardware = Ok(PreHirExpr::Var(
        reader
            .reader_names
            .iter()
            .next()
            .cloned()
            .expect("a reader name"),
    ));
    fresh.note_join_web_read_result(&reg(LR), &hardware);
    assert_eq!(fresh.join_web.leaks.len(), 1);
    let other_register = Ok(PreHirExpr::Var("r9".to_string()));
    fresh.note_join_web_read_result(&reg(0x4c), &other_register);
    assert_eq!(fresh.join_web.leaks.len(), 1, "another register is no leak");
}

#[test]
fn a_narrower_synthetic_read_of_the_web_register_is_a_leak() {
    // The same read taken at one byte: it has no SSA value either, and it
    // overlaps the web's register without matching its width.
    let (mut fresh, seed) = rebuilt_builder(&two_nested_movw_movt_arms());
    let reader = fresh.join_web.applied[0].clone();
    fresh.current_lowering_site = Some(LoweringSite {
        block_idx: 5,
        op_idx: 1,
    });
    let hardware = Ok(PreHirExpr::Var(
        reader
            .reader_names
            .iter()
            .next()
            .cloned()
            .expect("a reader name"),
    ));
    let narrow = Varnode { size: 1, ..reg(LR) };
    fresh.note_join_web_read_result(&narrow, &hardware);
    assert_eq!(fresh.join_web.leaks.len(), 1, "a narrower read is a leak");
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Validation)
    );
    // The next register does not overlap: no leak.
    fresh.join_web.leaks.clear();
    let next = Varnode {
        offset: LR + 4,
        ..reg(LR)
    };
    fresh.note_join_web_read_result(&next, &hardware);
    assert!(fresh.join_web.leaks.is_empty());
}

#[test]
fn a_temporary_read_that_no_statement_assigns_is_reported() {
    // The rebuild is discarded when it reads a builder temporary nothing
    // assigns that the first lowering did not.
    let runs = runs(&two_nested_movw_movt_arms());
    assert!(
        unassigned_temp_reads(&runs.last).is_empty(),
        "the repaired fixture reads only assigned temporaries"
    );
    let mut broken = runs.last.clone();
    broken.body.push(PreHirStmt::Expr(
        PreHirExpr::Call {
            target: "sink".to_string(),
            args: vec![PreHirExpr::Var("uVar9999".to_string())],
            ty: NirType::Unknown,
            origin: Default::default(),
        },
        Default::default(),
    ));
    let reads = unassigned_temp_reads(&broken);
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert!(
        reads.keys().all(|text| !text.contains("uVar9999")),
        "statements are keyed with names erased: {reads:?}"
    );
    broken.body.insert(
        0,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var("uVar9999".to_string()),
            rhs: PreHirExpr::Const(1, NirType::Unknown),
            origin: Default::default(),
        },
    );
    assert!(
        unassigned_temp_reads(&broken).is_empty(),
        "an assignment initializes it"
    );
}

/// The two-arm join of `two_nested_movw_movt_arms`, with arm A's last write
/// reading another register that the arm wrote twice:
/// `r1 = movw; r1 = movt; lr = movw; lr = r1 + 4`.
fn leaf_reads_a_register() -> PcodeFunction {
    let mut arm_a = movw_movt(0x3000, reg(0x24), 0x10, 1);
    arm_a.extend([
        mk(
            0x71,
            0x3008,
            PcodeOpcode::IntZExt,
            Some(reg(LR)),
            vec![Varnode::constant(0x4530, 2)],
        ),
        mk(
            0x72,
            0x300c,
            PcodeOpcode::IntAdd,
            Some(reg(LR)),
            vec![reg(0x24), Varnode::constant(4, 4)],
        ),
        branch(0x73, 0x3010, 0x6000),
    ]);
    nested_arms(arm_a, movw_movt_then_join(0x4000, 0x1111, 7))
}

#[test]
fn a_web_write_whose_operand_reads_another_variable_discards_the_rebuild() {
    // V8, through the real lowering: the operand `r1` of arm A's last write is
    // recorded when the rebuild lowers it, and the recorded name must be the
    // name `r1`'s defining write was emitted under.
    let (mut fresh, seed) = rebuilt_builder(&leaf_reads_a_register());
    assert!(
        !fresh.join_web.leaf_reads.is_empty(),
        "the rebuild's lowering records the operand reads of a web's writes"
    );
    assert_eq!(fresh.validate_join_web_repair(&seed), Ok(()));
    let value = fresh.join_web.leaf_reads[0].value;
    let site = fresh
        .join_web_leaf_site(value)
        .expect("the operand is an operation's value");
    let op = fresh.pcode.blocks[site.block as usize].ops[site.op as usize].clone();
    let output = op.output.clone().expect("an output");
    let key = MaterializedVarnodeKey::new(&output, &op);
    assert!(
        fresh.materialized_vns.contains_key(&key),
        "the operand's definition is emitted under a name"
    );
    // The same read now disagrees with the name its definition was emitted
    // under: the new write would take its operand from another variable.
    fresh.materialized_vns.insert(key, "uVar8888".to_string());
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Validation)
    );
}

#[test]
fn a_predecessor_definition_recovered_at_a_merge_past_a_later_write_declines_the_rebuild() {
    // V5 through a production caller, not the helper: `resolve_ssa_value_to_expr`
    // lowers the definition at the first join (`uniq = lr + 4`, block 3 op 0)
    // for a use at the second join (block 6 op 1) and its operand `lr` is read
    // at block 3 while the expression is placed at block 6, with a later write
    // of the web in block 4 between them.
    let (mut fresh, seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    assert!(fresh.join_web.placements.is_empty());
    let def_value = fresh
        .scalar_ssa
        .operation_outputs
        .get(&SsaOpSite { block: 3, op: 0 })
        .and_then(|pieces| pieces.first())
        .map(|piece| piece.value)
        .expect("the definition has an SSA value");
    let usage = LoweringSite {
        block_idx: 6,
        op_idx: 1,
    };
    let expr = fresh.with_lowering_site(usage, |this| this.resolve_ssa_value_to_expr(def_value, 6));
    assert!(
        expr.is_some(),
        "the production caller lowers the definition"
    );
    assert!(
        !fresh.join_web.placements.is_empty(),
        "the read of the web register was recorded at the chokepoint"
    );
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Reevaluation)
    );
    // Control: the same definition resolved for a use at its own block has
    // no write of the web between the two sites.
    let (mut fresh, seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    let own = LoweringSite {
        block_idx: 3,
        op_idx: 0,
    };
    fresh.with_lowering_site(own, |this| this.resolve_ssa_value_to_expr(def_value, 4));
    assert_eq!(fresh.validate_join_web_repair(&seed), Ok(()));
}

#[test]
fn a_web_read_without_a_known_site_declines_the_rebuild() {
    // A read of a web register with no lowering site (or lowered while the
    // site does not follow the operation) cannot be placed: conservative.
    let (mut fresh, seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    fresh
        .join_web
        .placements
        .push(crate::midend::builder::join_web::JoinWebPlacement {
            read: None,
            placed: Some(LoweringSite {
                block_idx: 6,
                op_idx: 1,
            }),
            web: 0,
        });
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Reevaluation)
    );
}

#[test]
fn a_real_lowered_read_that_misses_the_web_name_discards_the_rebuild() {
    // V6, through the wiring in `lower_varnode`: unbind one value of the web
    // so the real lowering of the join's read falls back to the hardware name.
    let (mut fresh, seed) = rebuilt_builder(&two_nested_movw_movt_arms());
    assert_eq!(fresh.validate_join_web_repair(&seed), Ok(()));
    assert!(fresh.join_web.leaks.is_empty());
    let phi = *fresh.join_web.applied[0]
        .values
        .iter()
        .find(|value| {
            matches!(
                fresh.scalar_ssa.value(**value).map(|fact| fact.definition),
                Some(fission_midend_core::ir::SsaValueDefinition::Phi { block: 5 })
            )
        })
        .expect("the join's phi");
    fresh.ssa_emission.bindings.remove(&phi);
    fresh.current_lowering_site = Some(LoweringSite {
        block_idx: 5,
        op_idx: 0,
    });
    let expr = fresh
        .lower_varnode(&reg(LR), &mut HashSet::default())
        .expect("the read lowers");
    assert_eq!(
        fresh.join_web.leaks.len(),
        1,
        "the real read of the join came out as {expr:?} and must be a leak"
    );
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Validation)
    );
}

#[test]
fn the_post_build_gate_discards_a_rebuild_that_reads_an_unassigned_temporary() {
    // V7, through `build_hir`: the rebuilt function is tampered with after its
    // pass, as a later stage would, and the gate in `build_hir` must see it.
    let pcode = two_nested_movw_movt_arms();
    let untampered = runs(&pcode);
    assert_eq!(untampered.stats.join_web_repaired_count, 1);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|hir| {
            hir.body.push(PreHirStmt::Expr(
                PreHirExpr::Call {
                    target: "sink".to_string(),
                    args: vec![PreHirExpr::Var("uVar9999".to_string())],
                    ty: NirType::Unknown,
                    origin: Default::default(),
                },
                Default::default(),
            ));
        }));
    });
    let tampered = runs(&pcode);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(tampered.stats.join_web_repaired_count, 0);
    assert_eq!(tampered.stats.join_web_declined_validation_count, 1);
    assert_eq!(
        tampered.first, tampered.last,
        "the first lowering is kept byte for byte"
    );
}

/// `build_hir` of `pcode` under a NirBuild budget of `limit`, and the meter.
fn build_under_budget(
    pcode: &PcodeFunction,
    limit: Option<u64>,
) -> (
    Result<PreHirFunction, MlilPreviewError>,
    fission_core::work_budget::WorkMeter,
    crate::midend::builder::telemetry::MaterializationTelemetry,
) {
    use fission_core::work_budget::{StageWorkLimits, WorkMeter, with_work_scope};
    let options = options();
    let meter = WorkMeter::new(StageWorkLimits {
        nir_build: limit.unwrap_or(u64::MAX),
        normalize: u64::MAX,
        render: u64::MAX,
    });
    let mut builder = PreviewBuilder::new_with_binary(pcode, &options, None, None);
    let result = with_work_scope(meter.clone(), || builder.build_hir("join_web", 0x1000));
    (result, meter, builder.telemetry.materialization.clone())
}

#[test]
fn a_rebuild_does_not_spend_the_budget_the_first_lowering_left() {
    let pcode = two_nested_movw_movt_arms();
    let (repaired, meter, stats) = build_under_budget(&pcode, None);
    let repaired = repaired.expect("an unlimited budget repairs");
    assert_eq!(stats.join_web_repaired_count, 1);
    let first_lowering = meter.usage().nir_build;
    assert!(first_lowering > 0);
    // Only a few units more than the first lowering used: the rebuild cannot
    // fit, so it must not run, and the function must not become exhausted.
    let (tight, meter, stats) = build_under_budget(&pcode, Some(first_lowering + 1));
    let tight = tight.expect("the function the first lowering built stays built");
    assert_eq!(
        meter.exhausted(),
        None,
        "a skipped rebuild leaves the budget alone"
    );
    assert_eq!(
        meter.usage().nir_build,
        first_lowering,
        "the budget state is exactly the first lowering's"
    );
    assert_eq!(stats.join_web_declined_budget_count, 1);
    assert_eq!(stats.join_web_repaired_count, 0);
    assert_ne!(
        tight, repaired,
        "the skipped rebuild keeps the first lowering"
    );
    // Control: the same function with room for the rebuild is repaired, and
    // the rebuild's work is still not charged to the function's meter.
    let (roomy, meter, stats) = build_under_budget(&pcode, Some(first_lowering * 4));
    assert_eq!(roomy.expect("repaired"), repaired);
    assert_eq!(stats.join_web_repaired_count, 1);
    assert_eq!(meter.usage().nir_build, first_lowering);
    assert_eq!(meter.exhausted(), None);
}

#[test]
fn a_rebuild_that_outruns_its_scratch_budget_leaves_the_function_built() {
    // Headroom exactly the first lowering's use lets the rebuild start. Work
    // charged during the rebuild past that headroom (here by the tamper seam,
    // as the validation's own lowering would) exhausts the scratch meter, and
    // the rebuild is discarded whatever the checks say.
    let pcode = two_nested_movw_movt_arms();
    let (repaired, meter, _) = build_under_budget(&pcode, None);
    let repaired = repaired.expect("repaired");
    let first_lowering = meter.usage().nir_build;
    // The first lowering alone, for the byte comparison.
    let (skipped, _, _) = build_under_budget(&pcode, Some(first_lowering + 1));
    let skipped = skipped.expect("built");
    assert_ne!(skipped, repaired);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|_| {
            fission_core::work_budget::charge(
                fission_core::work_budget::WorkStage::NirBuild,
                1 << 40,
            );
        }));
    });
    let (result, meter, stats) = build_under_budget(&pcode, Some(first_lowering * 4));
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| *slot.borrow_mut() = None);
    let result = result.expect("the function stays built");
    assert_eq!(
        stats.join_web_declined_budget_count, 1,
        "reached the exhaustion branch"
    );
    assert_eq!(stats.join_web_repaired_count, 0);
    assert_eq!(result, skipped, "the first lowering is kept");
    assert_eq!(meter.exhausted(), None);
    assert_eq!(meter.usage().nir_build, first_lowering);
}

#[test]
fn a_discarded_rebuild_gives_back_the_structuring_wave_counters() {
    // The wave counters are a per-thread channel the structuring adds to
    // while it lowers: a rebuild that is discarded must not leave its counts
    // behind, or one function is counted twice.
    use fission_midend_core::wave_stats::{
        add_entry_param_promotions, reset_normalize_wave_stats, take_normalize_wave_stats,
    };
    let pcode = two_nested_movw_movt_arms();
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|hir| {
            add_entry_param_promotions(100);
            hir.body.push(PreHirStmt::Expr(
                PreHirExpr::Call {
                    target: "sink".to_string(),
                    args: vec![PreHirExpr::Var("uVar9999".to_string())],
                    ty: NirType::Unknown,
                    origin: Default::default(),
                },
                Default::default(),
            ));
        }));
    });
    reset_normalize_wave_stats();
    add_entry_param_promotions(7);
    let tampered = runs(&pcode);
    let counted = take_normalize_wave_stats().entry_param_promotion_spill_rename_count;
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(tampered.stats.join_web_declined_validation_count, 1);
    assert_eq!(counted, 7, "the discarded rebuild's counts are not kept");
}

#[test]
fn the_raw_prepass_build_is_not_repaired() {
    // `build_raw_hir` feeds call arities and parameter types only; a repair
    // there would be a second lowering for names nobody reads.
    let pcode = two_nested_movw_movt_arms();
    let options = options();
    let raw = crate::midend::build_raw_hir(&pcode, "join_web", 0x1000, &options, None, None)
        .expect("raw build");
    let mut plain = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    let first = plain.build_hir_pass("join_web", 0x1000).expect("first");
    assert_eq!(raw, first, "the raw build is the first lowering");
    assert_ne!(
        raw,
        runs(&pcode).last,
        "the repaired build differs, so the comparison can fail"
    );
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn set(name: &str) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_string()),
        rhs: var("x"),
        origin: Default::default(),
    }
}

fn read(name: &str) -> PreHirStmt {
    PreHirStmt::Expr(
        PreHirExpr::Call {
            target: "sink".to_string(),
            args: vec![var(name)],
            ty: NirType::Unknown,
            origin: Default::default(),
        },
        Default::default(),
    )
}

fn branch_on_c(then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        cond: var("c"),
        then_body: std::rc::Rc::new(then_body),
        else_body: std::rc::Rc::new(else_body),
        origin: Default::default(),
    }
}

#[test]
fn a_web_name_read_on_a_path_that_does_not_assign_it_is_reported() {
    use crate::midend::builder::join_web::reads_before_assignment;
    let mut function = runs(&two_nested_movw_movt_arms()).first;
    let names = vec!["m".to_string()];
    let mut check = |body: Vec<PreHirStmt>| {
        function.body = body;
        reads_before_assignment(&function, &names)
    };
    assert!(!check(vec![set("m"), read("m")]), "assigned, then read");
    assert!(check(vec![read("m")]), "read, never assigned");
    assert!(
        check(vec![branch_on_c(vec![set("m")], vec![]), read("m")]),
        "assigned on one arm only"
    );
    assert!(
        !check(vec![branch_on_c(vec![set("m")], vec![set("m")]), read("m")]),
        "assigned on both arms"
    );
    assert!(
        check(vec![
            PreHirStmt::Goto("L".to_string()),
            set("m"),
            PreHirStmt::Label("L".to_string()),
            read("m"),
        ]),
        "a goto jumps over the assignment"
    );
    assert!(
        !check(vec![
            set("m"),
            PreHirStmt::While {
                cond: var("c"),
                body: std::rc::Rc::new(vec![read("m"), set("m")]),
                origin: Default::default(),
            },
        ]),
        "assigned before the loop that reads it"
    );
    assert!(
        check(vec![PreHirStmt::While {
            cond: var("c"),
            body: std::rc::Rc::new(vec![read("m"), set("m")]),
            origin: Default::default(),
        }]),
        "the first iteration reads it unassigned"
    );
}

#[test]
fn the_post_build_gate_discards_a_rebuild_that_reads_a_web_name_before_assigning_it() {
    // V9, through `build_hir`: the rebuilt function reads every name it
    // assigns before its first statement. No name is unassigned (V7 stays
    // quiet), but the reads precede the writes.
    let pcode = two_nested_movw_movt_arms();
    assert_eq!(runs(&pcode).stats.join_web_repaired_count, 1);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|hir| {
            let mut assigned = Vec::new();
            fn collect(stmts: &[PreHirStmt], out: &mut Vec<String>) {
                for stmt in stmts {
                    match stmt {
                        PreHirStmt::Assign {
                            lhs: PreHirLValue::Var(name),
                            ..
                        } => out.push(name.clone()),
                        PreHirStmt::If {
                            then_body,
                            else_body,
                            ..
                        } => {
                            collect(then_body, out);
                            collect(else_body, out);
                        }
                        PreHirStmt::Block(body) => collect(body, out),
                        _ => {}
                    }
                }
            }
            collect(&hir.body, &mut assigned);
            let reads: Vec<PreHirStmt> = assigned.iter().map(|name| read(name)).collect();
            hir.body.splice(0..0, reads);
        }));
    });
    let tampered = runs(&pcode);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(tampered.stats.join_web_repaired_count, 0);
    assert_eq!(tampered.stats.join_web_declined_validation_count, 1);
    assert_eq!(tampered.first, tampered.last);
}
