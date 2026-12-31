//! Issue #2060: a register read at a join sees the last write on every path.
//!
//! Every fixture uses ARM32 `lr` (a register scalar-SSA emission declines
//! because the prologue pushes it), scratch varnodes in
//! `RUST_SLEIGH_UNIQUE_SPACE_ID`, and the `movw`/`movt` p-code shape. The
//! tests assert on names found in the output, never on a particular name.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::join_web::{
    JoinWebDecline, JoinWebPlacement, JoinWebRepairFailure, JoinWebSeed, unassigned_temp_reads,
};
use crate::midend::builder::materialize::test_support::{in_forced_fcs_run, test_options};
use crate::midend::support::LoweringSite;
use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

const LR: u64 = 0x58;

pub(super) fn reg(offset: u64) -> Varnode {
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

pub(super) fn options() -> MlilPreviewOptions {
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
    crate::midend::orchestrate::builder_names::render_mlil_preview(
        pcode,
        "join_web",
        0x1000,
        &options(),
    )
    .expect("render")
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

pub(super) fn two_nested_movw_movt_arms() -> PcodeFunction {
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
    // A rebuild that already fails a check stops lowering and returns an
    // error; the placements and leaks it recorded are what the tests read.
    let _ = fresh.build_hir_pass("join_web", 0x1000);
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
    // A rebuild that already fails a check stops lowering and returns an
    // error; the placements and leaks it recorded are what the tests read.
    let _ = fresh.build_hir_pass("join_web", 0x1000);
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

/// `reevaluated_across_a_later_write` with the first join's definition and
/// the second join's use going through `r0`: block 3 writes `r0 = lr + 4`,
/// block 4 then rewrites `lr`, block 5 writes `r0 = 9`, and the merge stores
/// `r0`, so the merge binding is a select of the two predecessors' values and
/// is lowered by a synthesizer, not by an operation under a caller's site.
fn merge_select_across_a_later_write() -> PcodeFunction {
    let mut pcode = reevaluated_across_a_later_write();
    let r0 = reg(0);
    pcode.blocks[3].ops[0].output = Some(r0.clone());
    pcode.blocks[5].ops.insert(
        0,
        mk(
            0x75,
            0x4800,
            PcodeOpcode::Copy,
            Some(r0.clone()),
            vec![Varnode::constant(9, 4)],
        ),
    );
    pcode.blocks[6].ops[0].inputs[2] = r0;
    pcode
}

#[test]
fn a_merge_select_lowered_past_a_later_write_declines_the_rebuild() {
    // V5 through the real builder, no outer `with_lowering_site`: the merge
    // binding's incoming value reads `lr` at the join's definition but is
    // placed at the merge, past block 4's write of the web.
    let pcode = merge_select_across_a_later_write();
    let (fresh, seed) = rebuilt_builder(&pcode);
    let rejected = fresh
        .join_web
        .rejected_placement
        .get()
        .expect("the rejected placement survives its speculative fork");
    assert_eq!(
        rejected.read,
        Some(LoweringSite {
            block_idx: 3,
            op_idx: 0
        })
    );
    assert_eq!(
        rejected.placed,
        Some(LoweringSite {
            block_idx: 6,
            op_idx: 0
        })
    );
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation),
        "the rebuild stopped at the violation"
    );
    // The same decision through the production entry point.
    let opts = options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &opts, None, None);
    builder.build_hir("join_web", 0x1000).expect("final pass");
    assert!(
        builder.join_web.applied.is_empty(),
        "the declined rebuild is not kept"
    );
    assert_eq!(
        builder
            .telemetry
            .materialization
            .join_web_declined_reevaluation_count,
        1
    );
    let _ = seed;
}

/// A branch block that writes the call argument `r0` and branches on `lr`,
/// an arm that overwrites `r0` and rewrites `lr`, and the call block both
/// reach: the call argument is a select on the branch's cached condition.
fn call_argument_triangle_on_a_web_condition() -> PcodeFunction {
    let mut pcode = reevaluated_across_a_later_write();
    let r0 = reg(0x20);
    pcode.blocks[3].successors = vec![4, 6];
    pcode.blocks[3].ops[0] = mk(
        0x70,
        0x3000,
        PcodeOpcode::Copy,
        Some(r0.clone()),
        vec![Varnode::constant(0, 4)],
    );
    pcode.blocks[3].ops[1].inputs[0] = reg(LR);
    pcode.blocks[3].ops[2].inputs[0] = Varnode::constant(0x5000, 8);
    pcode.blocks[4].ops.insert(
        0,
        mk(
            0x76,
            0x4000,
            PcodeOpcode::Copy,
            Some(r0),
            vec![Varnode::constant(1, 4)],
        ),
    );
    pcode.blocks[5] = blk(
        5,
        0x4800,
        Vec::new(),
        vec![mk(
            0x74,
            0x4800,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 4)],
        )],
    );
    let ops = &mut pcode.blocks[6].ops;
    ops[0] = ops[1].clone();
    ops[1] = mk(
        0x83,
        0x5004,
        PcodeOpcode::Call,
        None,
        vec![Varnode::constant(0x7000, 4)],
    );
    pcode
}

#[test]
fn a_triangle_select_on_a_cached_web_condition_declines_the_rebuild() {
    // `triangle_select_arg` takes the branch's condition from
    // `lower_block_terminator`, which serves it from `terminator_cache`: the
    // condition reads `lr` at block 3, and is placed at the call in block 6
    // past block 4's write of `lr`. (A full-pipeline ARM fixture with a
    // recovered call argument was not feasible: `r0` is either SSA-owned or
    // folded into the call's use, and the triangle path is not reached; the
    // consumer is driven at the call site of a real rebuild instead.)
    let pcode = call_argument_triangle_on_a_web_condition();
    let (mut fresh, _seed) = rebuilt_builder(&pcode);
    assert_eq!(
        fresh.join_web.aborted.get(),
        None,
        "the rebuild itself is clean"
    );
    // The body lowering lowered (and cached) the branch at its own site.
    fresh.lower_block_terminator(3).expect("branch block");
    assert!(fresh.terminator_cache.contains_key(&3));
    assert!(fresh.join_web.terminator_web_reads.contains(&3));
    assert_eq!(fresh.join_web.aborted.get(), None);
    let defs = [
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        LoweringSite {
            block_idx: 4,
            op_idx: 0,
        },
    ];
    let call = LoweringSite {
        block_idx: 6,
        op_idx: 1,
    };
    assert_eq!(fresh.conditional_overwrite_shapes(&defs, 6).len(), 1);
    // The replay aborts the rebuild before the arms are lowered, so the
    // select is not produced.
    let arg = fresh.with_lowering_site(call, |this| this.triangle_select_arg(&defs, 6));
    assert!(arg.is_none());
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation),
        "the cached condition's web read is replayed at the call"
    );
}

/// The first join's flag is computed in block 3 from `lr`, and the branch on it
/// is block 7 (the shape a predicated move splits off): the branch block
/// holds no operation on `lr`, and its condition reaches `lr` only through
/// the flag's definition in block 3.
fn branch_block_reading_a_web_through_a_flag() -> PcodeFunction {
    let mut pcode = reevaluated_across_a_later_write();
    pcode.blocks[3].successors = vec![7];
    pcode.blocks[3].ops[0] = mk(
        0x70,
        0x3000,
        PcodeOpcode::Copy,
        Some(uniq(0x960, 4)),
        vec![Varnode::constant(7, 4)],
    );
    pcode.blocks[3].ops[1].inputs[0] = reg(LR);
    pcode.blocks[3].ops[2] = branch(0x72, 0x3004, 0x6000);
    pcode.blocks.push(blk(
        7,
        0x6000,
        vec![4, 5],
        vec![cbranch(0x73, 0x6000, 0x4800, uniq(0x90b, 1))],
    ));
    pcode
}

fn plant_snapshot(pcode: &PcodeFunction, condition: PreHirExpr, block: usize) -> Runs {
    crate::midend::builder::join_web::PRE_PREPARE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |builder| {
            builder.insert_test_conditional_edge(block, condition.clone());
        }));
    });
    let result = runs(pcode);
    crate::midend::builder::join_web::PRE_PREPARE_HOOK.with(|slot| *slot.borrow_mut() = None);
    result
}

#[test]
fn a_conditional_copy_snapshot_that_reads_a_web_register_declines_the_rebuild() {
    // The edge-copy emitter prints the condition the prelude lowered, before
    // any web was named. No origin is planted: the prelude's text is a
    // condition that names `lr` by its hardware name, which no register
    // origin records.
    let pcode = branch_block_reading_a_web_through_a_flag();
    assert_eq!(
        runs(&pcode).stats.join_web_repaired_count,
        1,
        "a web is repaired"
    );
    let reads_by_name = plant_snapshot(&pcode, var("lr"), 7);
    assert_eq!(reads_by_name.stats.join_web_repaired_count, 0);
    assert_eq!(reads_by_name.first, reads_by_name.last);
}

#[test]
fn prepare_six_rejects_a_snapshot_reader_by_name_before_terminator_lowering() {
    use crate::midend::builder::join_web::LAST_GUARD_STAGE;

    let pcode = branch_block_reading_a_web_through_a_flag();
    let options = options();

    for (name, expected) in [("independent_condition", true), ("lr", false)] {
        let mut first = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        let mut checkpoint = None;
        first
            .build_hir_pass_with_checkpoint("join_web", 0x1000, &mut checkpoint, &mut None)
            .expect("first pass");
        let seed = first.join_web.repair.take().expect("repairable web");
        let checkpoint = checkpoint.expect("prelude checkpoint");
        let mut fresh = checkpoint.builder;
        fresh.join_web.seed = Some(std::rc::Rc::new(seed));
        // Branch 7 has no operation touching lr. With no recorded origin
        // for the hardware name, only reader_names can reject this condition.
        assert!(!fresh.register_origins.contains_key("lr"));
        fresh.insert_test_conditional_edge(7, var(name));
        let _ = LAST_GUARD_STAGE.with(|slot| slot.borrow_mut().take());
        let accepted = fresh.prepare_join_web_emission();
        let stage = LAST_GUARD_STAGE.with(|slot| slot.borrow_mut().take());
        assert_eq!(accepted, expected, "snapshot {name}: {stage:?}");
        assert_eq!(
            stage.as_deref(),
            if expected { None } else { Some("prepare#6") }
        );
    }
}

#[test]
fn register_origins_isolate_observed_and_rejected_forks_and_merge_accepted_ones() {
    use fission_midend_structuring::StructuringHost;

    let pcode = branch_block_reading_a_web_through_a_flag();
    let options = options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    builder.record_register_origin("parent", 0x10, 8);

    // Discarded observation never mutates parent.
    let _ = builder.lower_observed(|obs| {
        obs.record_register_origin("observed", 0x20, 4);
        Ok(())
    });
    assert!(!builder.register_origins.contains_key("observed"));

    // Declined isolated fork never mutates parent.
    let _ = builder.lower_isolated(|iso| {
        iso.record_register_origin("declined", 0x30, 4);
        Ok::<Option<()>, MlilPreviewError>(None)
    });
    assert!(!builder.register_origins.contains_key("declined"));

    // Accepted isolated fork merges new origins while preserving parent entries.
    let accepted = builder
        .lower_isolated(|iso| {
            iso.record_register_origin("parent", 0x99, 1);
            iso.record_register_origin("accepted", 0x40, 8);
            Ok(Some(()))
        })
        .expect("isolated ok");
    assert_eq!(accepted, Some(()));
    assert_eq!(builder.register_origins.get("parent"), Some(&(0x10, 8)));
    assert_eq!(builder.register_origins.get("accepted"), Some(&(0x40, 8)));
}

#[test]
fn validation_requires_a_checked_snapshot_branch_even_when_the_body_is_clean() {
    use crate::midend::builder::join_web::{LAST_GUARD_STAGE, PRE_PREPARE_HOOK};

    let pcode = branch_block_reading_a_web_through_a_flag();
    let (mut control, _) = rebuilt_builder(&pcode);
    let (_, condition) = control
        .lower_cbranch_condition_for_block(7)
        .expect("branch condition");
    PRE_PREPARE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |builder| {
            builder.insert_test_conditional_edge(7, condition.clone());
        }));
    });
    let (mut fresh, seed) = rebuilt_builder(&pcode);
    PRE_PREPARE_HOOK.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(fresh.validate_join_web_repair(&seed), Ok(()));
    assert!(fresh.join_web.conditional_checked.remove(&7));
    let _ = LAST_GUARD_STAGE.with(|slot| slot.borrow_mut().take());
    assert_eq!(
        fresh.validate_join_web_repair(&seed),
        Err(JoinWebRepairFailure::Validation)
    );
    assert_eq!(
        LAST_GUARD_STAGE
            .with(|slot| slot.borrow_mut().take())
            .as_deref(),
        Some("validate#16")
    );
}

#[test]
fn a_snapshot_condition_equal_to_the_rebuilds_lowering_and_free_of_webs_keeps_the_repair() {
    // Negative control for the text rule: the prelude's text equals what the
    // rebuild lowers and the lowering reads no web, so the repair stands.
    // (A flag defined in another block is a named value here, not an inlined
    // web read, so the read-a-web rule is a second line behind the text
    // rule and `touches_web`, not separately reachable from p-code.)
    let pcode = branch_block_reading_a_web_through_a_flag();
    let (mut fresh, _seed) = rebuilt_builder(&pcode);
    let (_, rebuilt) = fresh
        .lower_cbranch_condition_for_block(7)
        .expect("the branch condition");
    let kept = plant_snapshot(&pcode, rebuilt, 7);
    assert_eq!(kept.stats.join_web_repaired_count, 1);
}

#[test]
fn a_snapshot_condition_that_differs_from_the_rebuilds_lowering_declines() {
    // A block that touches no web at all, so only the text comparison can
    // decline: the condition of block 7 in a function whose web is elsewhere.
    let mut pcode = branch_block_reading_a_web_through_a_flag();
    pcode.blocks[3].ops[1].inputs[0] = uniq(0x92b, 4);
    let kept = runs(&pcode);
    assert_eq!(kept.stats.join_web_repaired_count, 1);
    let declined = plant_snapshot(&pcode, var("c"), 7);
    assert_eq!(declined.stats.join_web_repaired_count, 0);
}

#[test]
fn a_snapshot_block_that_touches_a_web_or_holds_a_leaf_declines_the_rebuild() {
    let pcode = reevaluated_across_a_later_write();
    // Control: a snapshot that mentions nothing of the web, in a block that
    // does not touch it.
    assert_eq!(
        plant_snapshot(&pcode, var("c"), 5)
            .stats
            .join_web_repaired_count,
        1
    );
    // Block 6 reads `lr` (not a leaf): `touches_web` alone.
    assert_eq!(
        plant_snapshot(&pcode, var("c"), 6)
            .stats
            .join_web_repaired_count,
        0
    );
    // Block 4 writes `lr` (a leaf): both holds_leaf and touches_web.
    // This is not independent coverage of holds_leaf.
    assert_eq!(
        plant_snapshot(&pcode, var("c"), 4)
            .stats
            .join_web_repaired_count,
        0
    );
}

#[test]
fn an_isolated_structuring_fork_cannot_hide_a_violation_or_its_web_reads() {
    use fission_midend_structuring::StructuringHost;
    let (mut fresh, _seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    fresh.join_web.aborted.set(None);
    assert!(!fresh.join_web.terminator_web_reads.contains(&77));
    let web_reads_before = fresh.join_web.web_reads;
    let read_site = LoweringSite {
        block_idx: 3,
        op_idx: 0,
    };
    // A fork whose body is adopted: the web reads it made are kept.
    let adopted =
        fresh.lower_isolated(|fork| {
            fork.join_web.terminator_web_reads.insert(77);
            fork.join_web.web_reads += 1;
            fork.join_web.leaf_reads.push(
                crate::midend::builder::join_web::JoinWebLeafRead::for_test(SsaValueId(9)),
            );
            fork.join_web.placements.push(JoinWebPlacement {
                read: Some(read_site),
                placed: None,
                web: 5,
            });
            fork.join_web
                .leaks
                .push(((0, 0, 0, 0, 0), "leak".to_owned()));
            Ok(Some(()))
        });
    assert!(matches!(adopted, Ok(Some(()))));
    assert!(fresh.join_web.terminator_web_reads.contains(&77));
    assert_eq!(fresh.join_web.web_reads, web_reads_before + 1);
    assert!(
        fresh
            .join_web
            .leaf_reads
            .iter()
            .any(|l| l.value == SsaValueId(9))
    );
    assert!(fresh.join_web.placements.iter().any(|p| p.web == 5));
    assert!(fresh.join_web.leaks.iter().any(|(_, n)| n == "leak"));
    // A fork that is declined and dropped still aborts the rebuild.
    assert_eq!(fresh.join_web.aborted.get(), None);
    let declined: Result<Option<()>, _> = fresh.lower_isolated(|fork| {
        fork.join_web_abort(JoinWebRepairFailure::Reevaluation, &read_site);
        Ok(None)
    });
    assert!(matches!(declined, Ok(None)));
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation)
    );
}

#[test]
fn a_cached_dispatch_expression_used_away_from_its_block_declines_in_release_too() {
    let (mut fresh, _seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    fresh.join_web.aborted.set(None);
    fresh.lowering.placement_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });
    fresh.guard_cached_expr_at_own_block(3);
    assert_eq!(fresh.join_web.aborted.get(), None, "own block is fine");
    fresh.lowering.placement_site = Some(LoweringSite {
        block_idx: 4,
        op_idx: 0,
    });
    fresh.guard_cached_expr_at_own_block(3);
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation)
    );
}

#[test]
fn a_cached_select_condition_reading_the_web_is_recorded_at_the_merge() {
    // Only the select's condition reads the web (`lr == 5` at block 3's
    // branch); the selected values are constants. The condition is lowered
    // at block 3, cached, then reused by the merge synthesizer past block
    // 4's write of `lr`: the cache hit must still record the read.
    let mut pcode = merge_select_across_a_later_write();
    pcode.blocks[3].ops[0].inputs = vec![Varnode::constant(7, 4), Varnode::constant(0, 4)];
    pcode.blocks[3].ops[1].inputs[0] = reg(LR);
    let (fresh, _seed) = rebuilt_builder(&pcode);
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation)
    );
}

#[test]
fn a_write_at_the_reads_own_operation_lies_between_read_and_placement() {
    // `W = W + 1`: the write is the read's own operation, and it takes effect
    // after the read but before any later placement of the read's expression.
    let (fresh, _) = rebuilt_builder(&reevaluated_across_a_later_write());
    let leaf = SsaOpSite { block: 4, op: 0 };
    let read = LoweringSite {
        block_idx: 4,
        op_idx: 0,
    };
    let placed = LoweringSite {
        block_idx: 6,
        op_idx: 1,
    };
    assert!(fresh.join_web_leaf_between(read, placed, leaf));
    // Control: the write at the next operation is also between them, and a
    // write in a block that cannot reach the placement is not.
    let later = SsaOpSite { block: 4, op: 1 };
    assert!(fresh.join_web_leaf_between(read, placed, later));
    let unreachable = SsaOpSite { block: 5, op: 0 };
    assert!(!fresh.join_web_leaf_between(read, placed, unreachable));
}

#[test]
fn a_web_read_placed_at_an_unknown_site_declines_the_rebuild() {
    // Through the read hook: a read of a web value lowered at a known site
    // while no outermost site is set has an unknown placement.
    let (mut fresh, _seed) = rebuilt_builder(&reevaluated_across_a_later_write());
    fresh.join_web.aborted.set(None);
    fresh.join_web.placements.clear();
    let name = fresh.join_web.applied[0].name.clone();
    fresh.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 1,
    });
    fresh.lowering.placement_site = None;
    fresh.join_web.pin = None;
    fresh.note_join_web_read_result(&reg(LR), &Ok(PreHirExpr::Var(name)));
    assert_eq!(fresh.join_web.placements.len(), 1);
    assert_eq!(fresh.join_web.placements[0].placed, None);
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Reevaluation)
    );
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
    // The leak already decides the discard: lowering stops reading registers.
    assert_eq!(
        fresh.join_web.aborted.get(),
        Some(JoinWebRepairFailure::Validation)
    );
    assert!(
        fresh
            .lower_varnode(&reg(LR), &mut HashSet::default())
            .is_err()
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
fn a_kept_rebuild_replaces_the_first_lowerings_wave_counts() {
    // The first lowering and the kept rebuild lower the same function; only
    // the rebuild's counts survive, on top of what the thread held before.
    use fission_midend_core::wave_stats::{
        add_entry_param_promotions, reset_normalize_wave_stats, take_normalize_wave_stats,
    };
    let pcode = two_nested_movw_movt_arms();
    crate::midend::builder::join_web::FIRST_PASS_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|| add_entry_param_promotions(1000)));
    });
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|_| add_entry_param_promotions(100)));
    });
    reset_normalize_wave_stats();
    add_entry_param_promotions(7);
    let kept = runs(&pcode);
    let counted = take_normalize_wave_stats().entry_param_promotion_spill_rename_count;
    crate::midend::builder::join_web::FIRST_PASS_HOOK.with(|slot| *slot.borrow_mut() = None);
    crate::midend::builder::join_web::REBUILD_TAMPER.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(kept.stats.join_web_repaired_count, 1, "the rebuild is kept");
    assert_eq!(counted, 107, "the first lowering's counts are replaced");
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
fn must_assigned_follows_do_while_for_switch_break_and_continue() {
    use crate::midend::builder::join_web::reads_before_assignment;
    use std::rc::Rc;
    let mut function = runs(&two_nested_movw_movt_arms()).first;
    let names = vec!["m".to_string()];
    let mut check = |body: Vec<PreHirStmt>| {
        function.body = body;
        reads_before_assignment(&function, &names)
    };
    let do_while = |body: Vec<PreHirStmt>| PreHirStmt::DoWhile {
        body: Rc::new(body),
        cond: var("c"),
        origin: Default::default(),
    };
    let when_c = |then_body: Vec<PreHirStmt>| branch_on_c(then_body, vec![]);
    // do-while: the body runs once before the test.
    assert!(!check(vec![do_while(vec![set("m")]), read("m")]));
    assert!(check(vec![do_while(vec![read("m"), set("m")])]));
    // for: init runs first; an assignment in the update runs after the body.
    let for_loop = |init: Option<PreHirStmt>, update: Option<PreHirStmt>| PreHirStmt::For {
        init: init.map(Box::new),
        cond: Some(var("c")),
        update: update.map(Box::new),
        body: Rc::new(vec![read("m")]),
        origin: Default::default(),
    };
    assert!(!check(vec![for_loop(Some(set("m")), None)]));
    assert!(check(vec![for_loop(None, Some(set("m")))]));
    // switch: a jump to the second case skips the first case's assignment
    // even though the first falls through into it.
    let switch = |first: Vec<PreHirStmt>, second: Vec<PreHirStmt>| PreHirStmt::Switch {
        expr: var("c"),
        cases: vec![
            PreHirSwitchCase {
                values: vec![1],
                body: Rc::new(first),
            },
            PreHirSwitchCase {
                values: vec![2],
                body: Rc::new(second),
            },
        ],
        default: Rc::new(vec![set("m")]),
        origin: Default::default(),
    };
    assert!(check(vec![switch(vec![set("m")], vec![read("m")])]));
    assert!(!check(vec![switch(
        vec![set("m")],
        vec![set("m"), read("m")]
    )]));
    // break leaves the loop past the assignment; continue goes to the test.
    assert!(!check(vec![
        do_while(vec![set("m"), PreHirStmt::Break]),
        read("m")
    ]));
    assert!(check(vec![
        do_while(vec![when_c(vec![PreHirStmt::Break]), set("m")]),
        read("m")
    ]));
    assert!(!check(vec![
        do_while(vec![set("m"), when_c(vec![PreHirStmt::Continue])]),
        read("m")
    ]));
    assert!(check(vec![
        do_while(vec![when_c(vec![PreHirStmt::Continue]), set("m")]),
        read("m")
    ]));
}

/// `switch (c) { case 1: first; case 2: second; default: default } m`.
fn switch_then_read_m(
    [first, second, default]: [Vec<PreHirStmt>; 3],
) -> crate::midend::PreHirFunction {
    use std::rc::Rc;
    let mut function = runs(&two_nested_movw_movt_arms()).first;
    let case = |value, body| PreHirSwitchCase {
        values: vec![value],
        body: Rc::new(body),
    };
    let switch = PreHirStmt::Switch {
        expr: var("c"),
        cases: vec![case(1, first), case(2, second)],
        default: Rc::new(default),
        origin: Default::default(),
    };
    function.body = vec![switch, read("m")];
    function
}

/// In an FCS run what follows a `switch` is reached by the arms that break or
/// run off their end, and by no other way: with a `default`, some arm always
/// runs.
#[test]
fn a_switch_is_left_only_the_ways_its_arms_leave_it() {
    use crate::midend::builder::join_web::reads_before_assignment_past;
    let names = vec!["m".to_string()];
    let unassigned_after =
        |arms| reads_before_assignment_past(&switch_then_read_m(arms), &names, &[], true);
    let sets = || vec![set("m")];
    let breaks = || vec![set("m"), PreHirStmt::Break];
    let returns = || vec![PreHirStmt::Return(None, Default::default())];
    let breaks_early = || vec![branch_on_c(vec![PreHirStmt::Break], vec![]), set("m")];

    assert!(
        !unassigned_after([sets(), sets(), sets()]),
        "every arm sets"
    );
    assert!(!unassigned_after([breaks(), sets(), breaks()]));
    assert!(
        !unassigned_after([returns(), sets(), sets()]),
        "an arm that returns does not come here"
    );
    assert!(
        unassigned_after([sets(), sets(), vec![]]),
        "no `default`: a value without a case comes here directly"
    );
    assert!(
        unassigned_after([vec![], sets(), sets()]),
        "a case that runs off its end leaves the switch, not for the next one"
    );
    assert!(
        unassigned_after([sets(), sets(), vec![read("c")]]),
        "a `default` that runs off its end"
    );
    assert!(unassigned_after([breaks_early(), sets(), sets()]));
    assert!(unassigned_after([sets(), sets(), breaks_early()]));
}

/// A default run also goes from a `switch` straight to the statement after it,
/// `default` or not, so what only the arms assign is not assigned there.
/// Default output is decided with that edge.
#[test]
fn a_default_run_goes_from_a_switch_straight_past_its_arms() {
    use crate::midend::builder::join_web::reads_before_assignment;
    let names = vec!["m".to_string()];
    let sets = || vec![set("m")];
    let returns = || vec![PreHirStmt::Return(None, Default::default())];
    for arms in [[sets(), sets(), sets()], [returns(), sets(), sets()]] {
        assert!(reads_before_assignment(&switch_then_read_m(arms), &names));
    }
}

/// `for (; cond;) body`, without its test when `cond` is `None`.
fn for_testing(cond: Option<PreHirExpr>, body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::For {
        init: None,
        cond,
        update: None,
        body: std::rc::Rc::new(body),
        origin: Default::default(),
    }
}

/// `while`, `do .. while` and `for` loops around `body` that test `value`.
fn loops_testing(value: i64, body: Vec<PreHirStmt>) -> [PreHirStmt; 3] {
    let cond = || PreHirExpr::Const(value, NirType::Bool);
    [
        PreHirStmt::While {
            cond: cond(),
            body: std::rc::Rc::new(body.clone()),
            origin: Default::default(),
        },
        PreHirStmt::DoWhile {
            body: std::rc::Rc::new(body.clone()),
            cond: cond(),
            origin: Default::default(),
        },
        for_testing(Some(cond()), body),
    ]
}

/// `while (1)`, `do .. while (1)`, `for (;;)` and `for (; 1;)` around `body`.
fn endless_loops(body: Vec<PreHirStmt>) -> [PreHirStmt; 4] {
    let [pre_tested, post_tested, counted] = loops_testing(1, body.clone());
    [pre_tested, post_tested, for_testing(None, body), counted]
}

/// `first; m`.
fn then_read_m(first: PreHirStmt) -> crate::midend::PreHirFunction {
    let mut function = runs(&two_nested_movw_movt_arms()).first;
    function.body = vec![first, read("m")];
    function
}

/// In an FCS run a loop whose test is never false is left only by a `break` or
/// a jump: what every way to a `break` assigns is assigned after the loop.
#[test]
fn an_endless_loop_is_left_only_by_its_breaks_in_an_fcs_run() {
    use crate::midend::builder::join_web::reads_before_assignment_past;
    let names = vec!["m".to_string()];
    let unassigned_after =
        |stmt| reads_before_assignment_past(&then_read_m(stmt), &names, &[], true);
    let when_c = |stmt| branch_on_c(vec![stmt], vec![]);

    for stmt in endless_loops(vec![set("m"), PreHirStmt::Break]) {
        assert!(!unassigned_after(stmt), "assigned before the only `break`");
    }
    for stmt in endless_loops(assigns_m_then_breaks()) {
        assert!(
            !unassigned_after(stmt),
            "`continue` does not leave the loop"
        );
    }
    for stmt in endless_loops(vec![when_c(PreHirStmt::Break), set("m")]) {
        assert!(unassigned_after(stmt), "a `break` before the assignment");
    }
    for stmt in endless_loops(vec![set("x")]) {
        assert!(
            !unassigned_after(stmt),
            "nothing comes past a loop without a `break`"
        );
    }
    for stmt in loops_testing(0, vec![set("x")]) {
        assert!(
            unassigned_after(stmt),
            "a test that is false leaves the loop"
        );
    }
    let tested = PreHirStmt::While {
        cond: var("c"),
        body: std::rc::Rc::new(vec![set("m"), PreHirStmt::Break]),
        origin: Default::default(),
    };
    assert!(
        unassigned_after(tested),
        "a test that may be false passes over the loop"
    );
}

/// `if (c) continue; m = ..; break;`, the body of a loop that is left with `m`
/// assigned. Its `continue` reaches the test without `m`, in all four forms.
fn assigns_m_then_breaks() -> Vec<PreHirStmt> {
    vec![
        branch_on_c(vec![PreHirStmt::Continue], vec![]),
        set("m"),
        PreHirStmt::Break,
    ]
}

/// A default run also passes over a loop whose test is never false: default
/// output is decided with that edge.
#[test]
fn a_default_run_goes_past_an_endless_loop() {
    use crate::midend::builder::join_web::reads_before_assignment;
    let names = vec!["m".to_string()];
    for stmt in endless_loops(assigns_m_then_breaks()) {
        assert!(reads_before_assignment(&then_read_m(stmt), &names));
    }
}

/// Being an FCS run is what selects those edges, for a `switch` as for a loop.
#[test]
fn an_fcs_run_follows_the_edges_the_statements_take() {
    use crate::midend::builder::join_web::reads_before_assignment;
    if !in_forced_fcs_run(concat!(
        module_path!(),
        "::an_fcs_run_follows_the_edges_the_statements_take"
    )) {
        return;
    }
    let names = vec!["m".to_string()];
    let arms = [vec![set("m")], vec![set("m")], vec![set("m")]];
    assert!(!reads_before_assignment(&switch_then_read_m(arms), &names));
    for stmt in endless_loops(assigns_m_then_breaks()) {
        assert!(!reads_before_assignment(&then_read_m(stmt), &names));
    }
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
