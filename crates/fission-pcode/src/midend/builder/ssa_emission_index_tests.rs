//! What SSA emission admission reads from an index, or asks once per
//! preparation, is what scanning the whole function for every storage found.

use super::*;
use crate::midend::builder::memory::param_width_evidence::{SsaStorageFamilies, SsaUseIndex};
use crate::midend::builder::ssa_test_support::{
    add, branch, c, call, cbranch, copy, func, op, random_function, reg, set, uni,
};
use fission_midend_core::ir::SsaValue;

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

fn lane(at: u64) -> SsaStorageKey {
    SsaStorageKey {
        space_id: 1 + at % 2,
        offset: 8 * at,
        size: 1 << (at % 4),
    }
}

/// A scalar SSA whose values sit in the first `lanes` lanes, some lanes
/// holding several values.
fn values_in_lanes(rng: &mut Rng, lanes: u64, count: usize) -> Vec<SsaValue> {
    (0..count)
        .map(|at| SsaValue {
            id: SsaValueId(at as u32),
            storage: lane(rng.below(lanes)),
            definition: SsaValueDefinition::Input,
        })
        .collect()
}

fn pieces_of(rng: &mut Rng, values: usize, most: u64) -> Vec<SsaAccessPiece> {
    (0..1 + rng.below(most))
        .map(|at| SsaAccessPiece {
            byte_offset: at as u32,
            value: SsaValueId(rng.below(values as u64) as u32),
        })
        .collect()
}

/// The storages one hop from `storages`: every access that holds one of
/// them adds its pieces, once.
fn one_hop(ssa: &NirScalarSsa, storages: &BTreeSet<SsaStorageKey>) -> BTreeSet<SsaStorageKey> {
    let mut reached = storages.clone();
    for pieces in ssa
        .operation_inputs
        .values()
        .chain(ssa.operation_outputs.values())
    {
        let held: Vec<SsaStorageKey> = pieces
            .iter()
            .map(|piece| ssa.values[piece.value.0 as usize].storage)
            .collect();
        if held.iter().any(|storage| storages.contains(storage)) {
            reached.extend(held);
        }
    }
    reached
}

/// Admitting whole families, and dropping the ones a refused storage breaks,
/// is what repeating the walk over every access until nothing changes
/// arrives at: for accesses of one piece and of several, chained through
/// shared storages or not, and for sets that hold all, part or none of a
/// family.
#[test]
fn storage_families_are_what_the_walks_over_every_access_arrive_at() {
    let mut rng = Rng(0x5eed_fa41_11e5_0001);
    let (mut grown, mut grown_through_a_chain, mut kept_as_it_was) = (0, 0, 0);
    let (mut dropped, mut dropped_through_a_chain, mut nothing_to_drop) = (0, 0, 0);
    let (mut wide_families, mut functions_without_a_family) = (0, 0);
    for case in 0..600 {
        let lanes = 2 + rng.below(22);
        let value_count = 1 + rng.below(3 * lanes) as usize;
        let values = values_in_lanes(&mut rng, lanes, value_count);
        // Mostly narrow accesses: a function where every access is wide is
        // one family, and then there is nothing to tell apart.
        let most_pieces = [1, 1, 2, 2, 3, 4][rng.below(6) as usize];
        let mut ssa = NirScalarSsa {
            values,
            ..Default::default()
        };
        for at in 0..rng.below(lanes) as u32 {
            ssa.operation_inputs.insert(
                SsaUseSite {
                    block: 0,
                    op: at,
                    input: 0,
                },
                pieces_of(&mut rng, value_count, most_pieces),
            );
        }
        for at in 0..rng.below(lanes) as u32 {
            ssa.operation_outputs.insert(
                SsaOpSite { block: 0, op: at },
                pieces_of(&mut rng, value_count, most_pieces),
            );
        }
        let families = SsaStorageFamilies::build(&ssa);
        wide_families += families
            .members()
            .iter()
            .filter(|family| family.len() >= 3)
            .count();
        functions_without_a_family += usize::from(families.members().is_empty());
        assert!(
            families
                .members()
                .iter()
                .all(|family| family.len() >= 2 && family.windows(2).all(|pair| pair[0] < pair[1])),
            "case {case}: {:?}",
            families.members()
        );
        for _ in 0..6 {
            // One lane past the generated ones: a storage no value has.
            let keep = 1 + rng.below(4);
            let storages: BTreeSet<SsaStorageKey> = (0..=lanes)
                .filter(|_| rng.below(4) < keep)
                .map(lane)
                .collect();

            let mut by_family = storages.clone();
            families.admit_whole(&mut by_family);
            let mut by_fixpoint = storages.clone();
            admit_whole_accesses_by_fixpoint(&ssa, &mut by_fixpoint);
            assert_eq!(
                by_family, by_fixpoint,
                "case {case}: admitting {storages:?}"
            );
            if by_family == storages {
                kept_as_it_was += 1;
            } else {
                grown += 1;
                grown_through_a_chain += usize::from(one_hop(&ssa, &storages) != by_family);
            }

            let mut by_family = storages.clone();
            families.drop_incomplete(&mut by_family);
            let mut by_fixpoint = storages.clone();
            drop_incomplete_accesses_by_fixpoint(&ssa, &mut by_fixpoint);
            assert_eq!(
                by_family, by_fixpoint,
                "case {case}: dropping from {storages:?}"
            );
            if by_family == storages {
                nothing_to_drop += 1;
            } else {
                dropped += 1;
                // One pass over the accesses is not enough when the storage
                // that breaks a family is two accesses away.
                let mut one_pass = storages.clone();
                for pieces in ssa
                    .operation_inputs
                    .values()
                    .chain(ssa.operation_outputs.values())
                {
                    let held: Vec<SsaStorageKey> = pieces
                        .iter()
                        .map(|piece| ssa.values[piece.value.0 as usize].storage)
                        .collect();
                    if held.iter().any(|storage| !storages.contains(storage)) {
                        for storage in held {
                            one_pass.remove(&storage);
                        }
                    }
                }
                dropped_through_a_chain += usize::from(one_pass != by_family);
            }
        }
    }
    assert!(
        grown > 600
            && grown_through_a_chain > 200
            && kept_as_it_was > 1100
            && dropped > 600
            && dropped_through_a_chain > 200
            && nothing_to_drop > 1100
            && wide_families > 150
            && functions_without_a_family > 120,
        "grown {grown} (chained {grown_through_a_chain}), kept {kept_as_it_was}; \
         dropped {dropped} (chained {dropped_through_a_chain}), nothing to drop \
         {nothing_to_drop}; {wide_families} families of three or more, \
         {functions_without_a_family} functions without one"
    );
}

/// The copies the index lists for a storage are the ones that name it, move
/// a value of it, or move a value into it, in the order the scalar SSA lists
/// them. Filtering all copies by any one of the three therefore finds what
/// filtering the listed ones does.
#[test]
fn the_copies_of_a_storage_are_the_ones_a_walk_over_all_copies_finds() {
    let mut rng = Rng(0x5eed_c0b1_e5a7_0002);
    let (mut three_storages, mut two_storages, mut one_storage) = (0, 0, 0);
    let (mut storages_without_a_copy, mut listed_apart) = (0, 0);
    for case in 0..300 {
        let lanes = 1 + rng.below(9);
        let value_count = 1 + rng.below(40) as usize;
        let mut ssa = NirScalarSsa {
            values: values_in_lanes(&mut rng, lanes, value_count),
            ..Default::default()
        };
        // A copy usually moves a value within its own storage; the index
        // must not rely on that.
        for _ in 0..rng.below(50) {
            let source = SsaValueId(rng.below(value_count as u64) as u32);
            let destination = if rng.below(3) == 0 {
                SsaValueId(rng.below(value_count as u64) as u32)
            } else {
                source
            };
            let storage = if rng.below(3) == 0 {
                lane(rng.below(lanes))
            } else {
                ssa.values[source.0 as usize].storage
            };
            ssa.out_of_ssa_copies.push(SsaOutOfSsaCopy {
                successor: rng.below(4) as u32,
                predecessor: rng.below(4) as u32,
                storage,
                source,
                destination,
            });
        }
        for copy in &ssa.out_of_ssa_copies {
            let touched: BTreeSet<SsaStorageKey> = [
                copy.storage,
                ssa.values[copy.source.0 as usize].storage,
                ssa.values[copy.destination.0 as usize].storage,
            ]
            .into_iter()
            .collect();
            *[&mut one_storage, &mut two_storages, &mut three_storages][touched.len() - 1] += 1;
        }
        let index = SsaUseIndex::build(&ssa);
        // One lane past the generated ones: a storage nothing touches.
        for at in 0..=lanes {
            let storage = lane(at);
            let touches = |copy: &&SsaOutOfSsaCopy| {
                copy.storage == storage
                    || ssa.values[copy.source.0 as usize].storage == storage
                    || ssa.values[copy.destination.0 as usize].storage == storage
            };
            let listed: Vec<&SsaOutOfSsaCopy> = index.copies_at(&ssa, storage).collect();
            let walked: Vec<&SsaOutOfSsaCopy> =
                ssa.out_of_ssa_copies.iter().filter(touches).collect();
            assert!(
                listed.len() == walked.len()
                    && listed
                        .iter()
                        .zip(&walked)
                        .all(|(listed, walked)| std::ptr::eq(*listed, *walked)),
                "case {case}, lane {at}: listed {listed:?}, walked {walked:?}"
            );
            storages_without_a_copy += usize::from(listed.is_empty());
            let position = |copy: &&SsaOutOfSsaCopy| {
                ssa.out_of_ssa_copies
                    .iter()
                    .position(|other| std::ptr::eq(other, *copy))
            };
            listed_apart += usize::from(
                listed
                    .windows(2)
                    .any(|pair| position(&pair[1]) > position(&pair[0]).map(|at| at + 1)),
            );
        }
    }
    assert!(
        three_storages > 150
            && two_storages > 1200
            && one_storage > 2300
            && storages_without_a_copy > 250
            && listed_apart > 500,
        "{three_storages} copies touch three storages, {two_storages} two, {one_storage} one; \
         {storages_without_a_copy} storages without a copy, {listed_apart} with copies apart \
         in the list"
    );
}

/// A generated function, sometimes ending in a branch through a register.
fn generated_function(seed: u64) -> PcodeFunction {
    let mut pcode = random_function(seed);
    if seed % 3 == 0 {
        let block = pcode.blocks.last_mut().expect("a generated block");
        let is_control = |op: &PcodeOp| {
            matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
            )
        };
        if block.ops.last().is_some_and(is_control) {
            block.ops.pop();
        }
        let mut operands = vec![reg(
            [0u64, 1, 4][(seed / 3 % 3) as usize],
            [4u32, 1, 2][(seed / 9 % 3) as usize],
        )];
        if seed / 27 % 2 == 1 {
            // The shape contract allows a second operand. It is not the
            // target, and it names a register the target does not overlap.
            operands.push(reg([5u64, 5, 0][(seed / 3 % 3) as usize], 1));
        }
        let mut branch = op(PcodeOpcode::BranchInd, None, operands);
        branch.seq_num = block.ops.len() as u32;
        branch.address = block.start_address;
        block.ops.push(branch);
        pcode.validate().expect("still valid p-code");
    }
    pcode
}

fn generated_options(seed: u64) -> MlilPreviewOptions {
    MlilPreviewOptions {
        // The generator's registers start at offsets 0, 1, 4 and 5.
        cspec_unaffected_offsets: match seed % 4 {
            0 => vec![],
            1 => vec![4],
            2 => vec![0, 5],
            _ => vec![1],
        },
        ..Default::default()
    }
}

/// The answers one preparation asks once (which registers an indirect branch
/// reads, which accesses sit at an offset the convention leaves unaffected)
/// are the answers every storage got by walking the function itself.
#[test]
fn what_admission_asks_once_is_what_each_storage_found_in_the_function() {
    let (mut branched, mut not_branched, mut preserved, mut not_preserved) = (0, 0, 0, 0);
    let (mut with_calls, mut without_calls) = (0, 0);
    let mut beside_the_target = 0;
    for seed in 0..400u64 {
        let pcode = generated_function(seed);
        let options = generated_options(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let facts = builder.ssa_admission_facts();
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        for &storage in ssa.inputs.keys() {
            let through = facts.branches_through(storage);
            assert_eq!(
                through,
                builder.ssa_storage_is_branched_through_by_scan(storage),
                "seed {seed}, {storage:?}"
            );
            // An operand after the target is not a register the branch goes
            // through.
            let named_after_the_target =
                pcode.blocks.iter().flat_map(|block| &block.ops).any(|op| {
                    op.opcode == PcodeOpcode::BranchInd
                        && op.inputs.iter().skip(1).any(|other| {
                            other.space_id == storage.space_id
                                && other.offset < storage.offset + u64::from(storage.size)
                                && storage.offset < other.offset + u64::from(other.size)
                        })
                });
            beside_the_target += usize::from(named_after_the_target && !through);
            *(if through {
                &mut branched
            } else {
                &mut not_branched
            }) += 1;

            let kept = builder.ssa_storage_is_preserved(storage, &facts);
            assert_eq!(
                kept,
                builder.ssa_storage_is_preserved_by_scan(storage),
                "seed {seed}, {storage:?}"
            );
            *(if kept {
                &mut preserved
            } else {
                &mut not_preserved
            }) += 1;
        }
        *(if builder.ssa_function_has_clobbering_call() {
            &mut with_calls
        } else {
            &mut without_calls
        }) += 1;
    }
    assert!(
        branched > 120
            && not_branched > 2500
            && preserved > 350
            && not_preserved > 2500
            && with_calls > 80
            && without_calls > 120
            && beside_the_target > 30,
        "branched through {branched}, not {not_branched}; preserved {preserved}, not \
         {not_preserved}; {with_calls} functions with calls, {without_calls} without; \
         {beside_the_target} storages named only by an operand after the target"
    );
}

fn x64_options() -> MlilPreviewOptions {
    let mut options = MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options
}

/// A counting loop over one register, with what the seed puts around it: a
/// call before the loop or inside it, a second register that changes in the
/// loop, a write of the counter's low half next to the writes of all of it.
///
/// ```text
/// b0: counter = 0; [call]; [other = 7]
/// b1: if counter < 4 goto b3
/// b2: counter = counter + 1; [low half of counter += 1]; [other += counter]; [call]
///     goto b1
/// b3: [other = other + 1]; return counter
/// ```
fn counting_loop(seed: u64) -> PcodeFunction {
    // rdi, rsi, rcx, rdx, r8, rbx
    let registers = [0x38u64, 0x30, 0x8, 0x10, 0x80, 0x18];
    let counter = reg(registers[(seed % 6) as usize], 8);
    let other = reg(registers[((seed / 6 + 1 + seed % 6) % 6) as usize], 8);
    let (call_before, call_inside) = (seed / 36 % 3 == 1, seed / 36 % 3 == 2);
    let (with_other, with_half) = (seed / 108 % 2 == 1, seed / 216 % 2 == 1);
    let condition = uni(0x100, 1);
    let mut entry = vec![copy(counter.clone(), c(0, 8))];
    if call_before {
        entry.push(call());
    }
    if with_other {
        entry.push(copy(other.clone(), c(7, 8)));
    }
    let head = vec![
        set(
            condition.clone(),
            PcodeOpcode::IntLess,
            vec![counter.clone(), c(4, 8)],
        ),
        cbranch(3, condition),
    ];
    let mut latch = vec![add(counter.clone(), counter.clone(), c(1, 8))];
    if with_half {
        let low = reg(counter.offset, 4);
        latch.push(add(low.clone(), low, c(1, 4)));
    }
    if with_other {
        latch.push(add(other.clone(), other.clone(), counter.clone()));
    }
    if call_inside {
        latch.push(call());
    }
    latch.push(branch(1));
    let mut exit = Vec::new();
    if with_other {
        exit.push(add(other.clone(), other, c(1, 8)));
    }
    exit.push(op(PcodeOpcode::Return, None, vec![counter]));
    func(vec![entry, head, latch, exit])
}

/// Preparing the plan of a function checks, as it goes, each answer it read
/// from an index against the walk that answer replaced. These functions get
/// that far: they have plans, with and without calls, with storages that
/// wide accesses hold together, and with blocks that take their entry value
/// from a predecessor.
#[test]
fn counting_loops_are_planned_with_every_index_checked_against_its_walk() {
    let options = x64_options();
    let (mut planned, mut declined, mut planned_with_calls, mut planned_with_families) =
        (0, 0, 0, 0);
    let (mut entry_values_from_predecessors, mut copies_placed) = (0, 0);
    for seed in 0..432u64 {
        let pcode = counting_loop(seed);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.prepare_ssa_emission();
        let plan = &builder.ssa_emission;
        if plan.storages.is_empty() {
            declined += 1;
            continue;
        }
        planned += 1;
        planned_with_calls += usize::from(builder.ssa_function_has_clobbering_call());
        let families = builder
            .ssa_use_index()
            .storage_families(&builder.scalar_ssa)
            .members();
        planned_with_families += usize::from(
            families
                .iter()
                .any(|family| family.iter().any(|storage| plan.storages.contains(storage))),
        );
        entry_values_from_predecessors += plan
            .entry_values
            .keys()
            .filter(|(block, storage)| {
                *block != 0
                    && !builder
                        .scalar_ssa
                        .phis
                        .get(&(*block as u32))
                        .is_some_and(|phis| phis.iter().any(|phi| phi.storage == *storage))
            })
            .count();
        copies_placed += plan.copies.values().map(Vec::len).sum::<usize>();
    }
    assert!(
        planned > 170
            && declined > 45
            && planned_with_calls > 100
            && planned_with_families > 70
            && entry_values_from_predecessors > 590
            && copies_placed > 590,
        "{planned} planned ({planned_with_calls} with calls, {planned_with_families} with \
         a family in the plan), {declined} declined; {entry_values_from_predecessors} entry \
         values taken from predecessors, {copies_placed} copies placed"
    );
}

/// The value a block leaves in a storage, as a walk back from its last
/// operation finds it.
fn written_last_by_walk(
    builder: &PreviewBuilder<'_>,
    block: usize,
    storage: SsaStorageKey,
) -> Option<SsaValueId> {
    let ssa = &builder.scalar_ssa;
    (0..builder.pcode.blocks[block].ops.len())
        .rev()
        .find_map(|op| {
            ssa.operation_outputs
                .get(&SsaOpSite {
                    block: block as u32,
                    op: op as u32,
                })?
                .iter()
                .find(|piece| ssa.values[piece.value.0 as usize].storage == storage)
                .map(|piece| piece.value)
        })
}

/// The table of last writes holds, for every block and emitted storage, the
/// value a walk back from the block's end finds, and with the entry values
/// it answers what `ssa_emitted_value_at_point` answers there.
#[test]
fn the_last_write_of_a_block_is_what_a_walk_back_from_its_end_finds() {
    let (mut written, mut written_again, mut never_written) = (0, 0, 0);
    let (mut in_wide_writes, mut from_the_entry, mut unknown) = (0, 0, 0);
    for seed in 0..300u64 {
        let pcode = generated_function(seed);
        let options = generated_options(seed);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        // Every other storage is emitted in odd seeds, every one in even.
        builder.ssa_emission.storages = ssa
            .inputs
            .keys()
            .copied()
            .enumerate()
            .filter(|(at, _)| seed % 2 == 0 || at % 2 == 0)
            .map(|(_, storage)| storage)
            .collect();
        let table = builder.ssa_values_written_last();
        assert!(
            table
                .keys()
                .all(|(_, storage)| builder.ssa_emission.storages.contains(storage)),
            "seed {seed}: the table holds a storage the plan does not emit"
        );
        builder.prepare_ssa_entry_values();
        for block in 0..pcode.blocks.len() {
            for &storage in &builder.ssa_emission.storages {
                let walked = written_last_by_walk(&builder, block, storage);
                assert_eq!(
                    table.get(&(block, storage)).copied(),
                    walked,
                    "seed {seed}, block {block}, {storage:?}"
                );
                let writes: Vec<&Vec<SsaAccessPiece>> = ssa
                    .operation_outputs
                    .range(
                        SsaOpSite {
                            block: block as u32,
                            op: 0,
                        }..SsaOpSite {
                            block: block as u32 + 1,
                            op: 0,
                        },
                    )
                    .map(|(_, pieces)| pieces)
                    .filter(|pieces| {
                        pieces
                            .iter()
                            .any(|piece| ssa.values[piece.value.0 as usize].storage == storage)
                    })
                    .collect();
                match writes.len() {
                    0 => never_written += 1,
                    1 => written += 1,
                    _ => written_again += 1,
                }
                in_wide_writes += usize::from(writes.last().is_some_and(|pieces| pieces.len() > 1));

                let leaves = walked.or_else(|| {
                    builder
                        .ssa_emission
                        .entry_values
                        .get(&(block, storage))
                        .copied()
                });
                assert_eq!(
                    leaves,
                    builder.ssa_emitted_value_at_point(
                        storage,
                        LoweringSite {
                            block_idx: block,
                            op_idx: pcode.blocks[block].ops.len(),
                        },
                    ),
                    "seed {seed}, block {block}, {storage:?}"
                );
                match (walked, leaves) {
                    (None, Some(_)) => from_the_entry += 1,
                    (None, None) => unknown += 1,
                    _ => {}
                }
            }
        }
    }
    assert!(
        written > 1400
            && written_again > 650
            && never_written > 4800
            && in_wide_writes > 1500
            && from_the_entry > 2400
            && unknown > 2300,
        "written once {written}, more than once {written_again}, never {never_written}; \
         {in_wide_writes} last writes of several pieces; {from_the_entry} blocks pass their \
         entry value on, {unknown} have none"
    );
}

/// A scalar SSA that fails its check is refused by heritage, and the plan is
/// not prepared for it; one that passes hands heritage's evidence on.
#[test]
fn a_scalar_ssa_that_fails_its_check_gets_no_heritage_and_no_plan() {
    let (mut refused, mut planned) = (0, 0);
    let x64 = x64_options();
    for seed in 0..240u64 {
        // Counting loops get plans; the generated functions do not, and have
        // more kinds of copies to break.
        let (pcode, options) = if seed % 2 == 0 {
            (counting_loop(seed / 2 * 7), x64.clone())
        } else {
            (generated_function(seed), generated_options(seed))
        };
        let sound = PreviewBuilder::new(&pcode, &options, None);
        assert!(sound.checked_scalar_ssa().is_ok(), "seed {seed}");
        let mut heritage = sound.clone();
        let checked = heritage
            .run_incremental_heritage()
            .unwrap_or_else(|error| panic!("seed {seed}: {error:?}"));
        heritage.prepare_checked_ssa_emission(checked);
        let mut unchecked = sound.clone();
        unchecked
            .run_incremental_heritage()
            .unwrap_or_else(|error| panic!("seed {seed}: {error:?}"));
        unchecked.prepare_ssa_emission();
        assert_eq!(
            heritage.ssa_emission.bindings, unchecked.ssa_emission.bindings,
            "seed {seed}: the plan does not depend on who ran the check"
        );
        planned += usize::from(!heritage.ssa_emission.storages.is_empty());

        if sound.scalar_ssa.out_of_ssa_copies.is_empty() {
            continue;
        }
        let mut broken = sound.clone();
        let nowhere = SsaValueId(broken.scalar_ssa.values.len() as u32 + 1);
        std::rc::Rc::make_mut(&mut broken.scalar_ssa).out_of_ssa_copies[0].source = nowhere;
        assert!(broken.checked_scalar_ssa().is_err(), "seed {seed}");
        assert!(
            matches!(
                broken.clone().run_incremental_heritage(),
                Err(MlilPreviewError::UnsupportedPattern("invalid scalar ssa"))
            ),
            "seed {seed}"
        );
        broken.prepare_ssa_emission();
        assert!(
            broken.ssa_emission.bindings.is_empty() && broken.ssa_emission.storages.is_empty(),
            "seed {seed}: a plan for a scalar SSA that failed its check"
        );
        refused += 1;
    }
    assert!(
        refused > 90 && planned > 45,
        "{refused} broken scalar SSAs refused, {planned} sound ones planned"
    );
}
