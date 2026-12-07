//! Issue #2060: a register read at a join sees the last write on every path.
//!
//! Stage 0 only observes: these tests pin what the detector flags, what it
//! leaves alone, and which reason it counts when it declines a web.
//! Every fixture uses ARM32 `lr` (a register scalar-SSA emission declines
//! because the prologue pushes it), scratch varnodes in
//! `RUST_SLEIGH_UNIQUE_SPACE_ID`, and the `movw`/`movt` p-code shape.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::join_web::{JoinWeb, JoinWebDecline};
use crate::midend::builder::materialize::test_support::test_options;
use crate::midend::builder::telemetry::MaterializationTelemetry;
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

/// A build of `pcode`, kept so a test can look at what the detector saw.
fn built(pcode: &PcodeFunction) -> PreviewBuilder<'static> {
    // The options outlive the builder in every test below; leaking one small
    // struct per test keeps the borrow simple.
    let options: &'static MlilPreviewOptions = Box::leak(Box::new(options()));
    let pcode: &'static PcodeFunction = Box::leak(Box::new(pcode.clone()));
    let mut builder = PreviewBuilder::new_with_binary(pcode, options, None, None);
    // The first lowering only: the detector is observed before any rebuild.
    builder.build_hir_pass("join_web", 0x1000).expect("build");
    builder
}

/// The name each last write of `web` was emitted under (`None`: not emitted).
fn leaf_names(builder: &PreviewBuilder<'_>, web: &JoinWeb) -> Vec<Option<String>> {
    web.leaves
        .iter()
        .map(|&leaf| builder.join_web_leaf_emitted_name(leaf).cloned())
        .collect()
}

fn declined_total(stats: &MaterializationTelemetry) -> usize {
    stats.join_web_declined_cfg_mismatch_count
        + stats.join_web_declined_entry_value_count
        + stats.join_web_declined_partial_width_count
        + stats.join_web_declined_guarded_write_count
        + stats.join_web_declined_loop_head_count
        + stats.join_web_declined_excluded_register_count
        + stats.join_web_declined_edge_copy_count
}

#[test]
fn flags_a_web_whose_last_writes_are_emitted_under_another_name() {
    // Each arm ends in a movt that reads the movw only through scratch lanes,
    // so it takes a fresh temporary while the join reader names `lr`.
    let builder = built(&two_nested_movw_movt_arms());
    let stats = &builder.telemetry.materialization;
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "{:?}",
        builder.join_web.webs
    );
    let web = &builder.join_web.webs[0];
    assert_eq!(web.leaves.len(), 2, "one last write per arm");
    assert!(!web.has_entry_leaf);
    assert_eq!(web.readers.len(), 1);
    assert_eq!(web.readers[0].1, "lr", "the reader took the hardware name");
    assert!(
        leaf_names(&builder, web)
            .iter()
            .all(|name| name.as_deref() != Some("lr")),
        "neither last write is emitted under the reader's name: {:?}",
        leaf_names(&builder, web)
    );
    assert_eq!(web.decline, None, "a plain two-arm web is repairable");
    assert_eq!(stats.join_web_inconsistent_count, 1);
    assert_eq!(stats.join_web_inconsistent_function_count, 1);
    assert_eq!(declined_total(stats), 0);
}

#[test]
fn flags_a_three_predecessor_web_lowered_before_its_last_write() {
    let builder = built(&three_arm_join_before_last_write());
    let stats = &builder.telemetry.materialization;
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "{:?}",
        builder.join_web.webs
    );
    // The join is lowered before the last arm is, so the web spans both
    // writes of the arms that carry a movw/movt and the plain load.
    assert!(builder.join_web.webs[0].leaves.len() >= 2);
    assert_eq!(stats.join_web_inconsistent_count, 1);
    assert_eq!(stats.join_web_inconsistent_function_count, 1);
}

#[test]
fn a_join_web_already_emitted_under_the_readers_name_is_not_flagged() {
    // Strong negative control: the same two-leaf web, but both incoming last
    // writes are emitted under the name the reader uses. Nothing here is
    // inconsistent, so nothing may be flagged and nothing may be counted. A
    // detector that flags every web fails this test; the first assertion shows
    // the fixture is a web the detector does flag before the names agree.
    //
    // No natural lowering produces the agreement for a register SSA emission
    // declines (the first write to claim a hardware name keeps it; every other
    // write takes a fresh temp), so the agreement is installed by hand.
    let mut builder = built(&two_nested_movw_movt_arms());
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "the fixture is flagged first"
    );
    let web = builder.join_web.webs[0].clone();
    let reader_name = web.readers[0].1.clone();
    let counted = builder
        .telemetry
        .materialization
        .join_web_inconsistent_count;
    let sites: Vec<_> = web
        .leaves
        .iter()
        .map(|&leaf| builder.join_web_leaf_site(leaf).expect("operation leaf"))
        .collect();
    for site in sites {
        let output = builder.pcode.blocks[site.block as usize].ops[site.op as usize]
            .output
            .clone()
            .expect("a write");
        builder.materialized_output_names.insert(
            (
                site.block as usize,
                site.op as usize,
                VarnodeKey::from(&output),
            ),
            reader_name.clone(),
        );
    }
    builder.detect_join_webs(0x1000);
    assert!(
        builder.join_web.webs.is_empty(),
        "both last writes are emitted as `{reader_name}`: {:?}",
        builder.join_web.webs
    );
    assert_eq!(
        builder
            .telemetry
            .materialization
            .join_web_inconsistent_count,
        counted,
        "a consistent web adds nothing to the counters"
    );
}

#[test]
fn a_single_dominating_write_has_no_web_and_counts_nothing() {
    // One write before the branch reaches every reader: there is no phi.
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
    let builder = built(&pcode);
    assert!(
        builder.join_web.webs.is_empty(),
        "{:?}",
        builder.join_web.webs
    );
    assert_eq!(
        builder
            .telemetry
            .materialization
            .join_web_inconsistent_count,
        0
    );
    assert_eq!(
        builder
            .telemetry
            .materialization
            .join_web_inconsistent_function_count,
        0
    );
}

#[test]
fn a_declined_web_counts_its_reason_and_only_that_reason() {
    // One arm reaches the join with the entry value, which other readers
    // share: the web is flagged, then declined for it.
    let pcode = nested_arms(
        movw_movt_then_join(0x3000, 0x4530, 6),
        vec![branch(0x62, 0x4000, 0x6000)],
    );
    let builder = built(&pcode);
    let stats = &builder.telemetry.materialization;
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "{:?}",
        builder.join_web.webs
    );
    assert_eq!(
        builder.join_web.webs[0].decline,
        Some(JoinWebDecline::EntryValue)
    );
    assert_eq!(stats.join_web_inconsistent_count, 1);
    assert_eq!(stats.join_web_declined_entry_value_count, 1);
    assert_eq!(declined_total(stats), 1, "no other reason is counted");
}

#[test]
fn a_write_guarded_by_a_same_block_skip_is_declined_as_guarded() {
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
    let builder = built(&nested_arms(arm, movw_movt_then_join(0x4000, 0x1111, 7)));
    let stats = &builder.telemetry.materialization;
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "{:?}",
        builder.join_web.webs
    );
    assert_eq!(
        builder.join_web.webs[0].decline,
        Some(JoinWebDecline::GuardedWrite)
    );
    assert_eq!(stats.join_web_declined_guarded_write_count, 1);
    assert_eq!(declined_total(stats), 1);
}

/// One leaf of the two-arm web emitted under the reader's name, the other
/// not: the web is still inconsistent, because the reader sees the wrong
/// value on the other path.
#[test]
fn a_web_with_only_one_leaf_under_the_readers_name_is_still_flagged() {
    let mut builder = built(&two_nested_movw_movt_arms());
    let web = builder.join_web.webs[0].clone();
    assert_eq!(web.leaves.len(), 2);
    let reader_name = web.readers[0].1.clone();
    let site = builder
        .join_web_leaf_site(web.leaves[0])
        .expect("operation leaf");
    let output = builder.pcode.blocks[site.block as usize].ops[site.op as usize]
        .output
        .clone()
        .expect("a write");
    builder.materialized_output_names.insert(
        (
            site.block as usize,
            site.op as usize,
            VarnodeKey::from(&output),
        ),
        reader_name.clone(),
    );
    let names = leaf_names(&builder, &web);
    assert_eq!(
        names
            .iter()
            .filter(|name| name.as_deref() == Some(reader_name.as_str()))
            .count(),
        1,
        "exactly one leaf is under the reader's name: {names:?}"
    );
    builder.detect_join_webs(0x1000);
    assert_eq!(
        builder.join_web.webs.len(),
        1,
        "one leaf under another name is enough to flag the web"
    );
}

/// The same fixture on another register: the stack pointer and the primary
/// return register are never renamed.
fn retarget(pcode: &PcodeFunction, from: u64, to: u64) -> PcodeFunction {
    let mut pcode = pcode.clone();
    for block in &mut pcode.blocks {
        for op in &mut block.ops {
            for vn in op.output.iter_mut().chain(op.inputs.iter_mut()) {
                if vn.space_id == RUST_SLEIGH_REGISTER_SPACE_ID && vn.offset == from {
                    vn.offset = to;
                }
            }
        }
    }
    pcode
}

#[test]
fn a_web_on_the_primary_return_register_is_declined_as_excluded() {
    let builder = built(&retarget(&two_nested_movw_movt_arms(), LR, 0x20));
    let flagged: Vec<_> = builder
        .join_web
        .webs
        .iter()
        .map(|web| web.decline)
        .collect();
    assert_eq!(
        flagged,
        vec![Some(JoinWebDecline::ExcludedRegister)],
        "{:?}",
        builder.join_web.webs
    );
    assert_eq!(
        builder
            .telemetry
            .materialization
            .join_web_declined_excluded_register_count,
        1
    );
}

#[test]
fn a_web_whose_cfg_differs_between_heritage_and_lowering_is_declined() {
    let mut builder = built(&two_nested_movw_movt_arms());
    let web = builder.join_web.webs[0].clone();
    let phi_by_output: std::collections::BTreeMap<_, _> = builder
        .scalar_ssa
        .phis
        .values()
        .flatten()
        .map(|phi| (phi.output, phi))
        .collect();
    let phis: std::collections::BTreeSet<_> = web.phis.iter().copied().collect();
    let leaves: std::collections::BTreeSet<_> = web.leaves.iter().copied().collect();
    let reason = |builder: &PreviewBuilder<'_>| {
        builder.join_web_decline_reason(
            web.storage,
            &phis,
            &leaves,
            false,
            &web.readers,
            &phi_by_output,
        )
    };
    assert_eq!(
        reason(&builder),
        None,
        "the unperturbed fixture is repairable"
    );
    // Lowering splits a successor edge heritage never saw.
    let join_block = web.readers[0].0.0;
    let pred = builder.heritage_predecessors[join_block]
        .first()
        .copied()
        .expect("the join has a predecessor");
    // `phi_by_output` borrows the SSA, not the successor table.
    builder.successors[pred].push(usize::MAX);
    assert_eq!(reason(&builder), Some(JoinWebDecline::CfgMismatch));
}

#[test]
fn a_read_of_a_value_the_emission_plan_names_is_not_recorded() {
    let mut builder = built(&two_nested_movw_movt_arms());
    let web = builder.join_web.webs[0].clone();
    let ((block, op, space, offset, size), name) = web.readers[0].clone();
    let vn = Varnode {
        space_id: space,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    builder.current_lowering_site = Some(crate::midend::support::LoweringSite {
        block_idx: block,
        op_idx: op,
    });
    builder.join_web.reads.clear();
    builder.note_join_register_fallback_read(&vn, &name);
    assert_eq!(
        builder.join_web.reads.len(),
        1,
        "a fallback read of a phi is recorded"
    );
    let value = web.phis[0];
    builder.join_web.reads.clear();
    builder
        .ssa_emission
        .bindings
        .insert(value, "named".to_string());
    builder.note_join_register_fallback_read(&vn, &name);
    assert!(
        builder.join_web.reads.is_empty(),
        "a value the plan already names is no fallback read"
    );
}
