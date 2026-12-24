//! Which copies can cross a lane web's boundary.

use super::*;
use crate::midend::builder::ssa_test_support::random_function;

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % bound as u64) as usize
    }
}

/// A copy across a web's boundary moves a value of one of the web's lanes,
/// so asking the copies that touch the lanes finds what asking every copy
/// does: for webs of one lane and of several, whether the plan emits the
/// copy's storage and transports its phi or not.
#[test]
fn a_web_is_crossed_by_a_copy_exactly_when_a_copy_at_its_lanes_crosses_it() {
    let options = MlilPreviewOptions::default();
    let mut rng = Rng(0x5eed_1a9e_3eb5_0003);
    let (mut crossed, mut closed, mut several_lanes, mut one_lane) = (0, 0, 0, 0);
    let (mut holds_both_ends, mut functions) = (0, 0);
    for seed in 0..400u64 {
        let pcode = random_function(seed);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        if builder.scalar_ssa.out_of_ssa_copies.is_empty() {
            continue;
        }
        functions += 1;
        // Heritage puts a phi and its operands in one high variable, so no
        // copy of these functions leaves its web. A copy that is not
        // coalesced does; regroup the values of two seeds in three so that
        // some are not.
        if seed % 3 != 0 {
            let ssa = std::rc::Rc::make_mut(&mut builder.scalar_ssa);
            for (at, high) in ssa.value_high_variables.iter_mut().enumerate() {
                *high = SsaHighVariableId((at as u64 % (2 + seed % 3)) as u32);
            }
        }
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        for round in 0..3 {
            builder.ssa_emission.storages = ssa
                .inputs
                .keys()
                .copied()
                .enumerate()
                .filter(|(at, _)| round != 1 || at % 2 == 0)
                .map(|(_, storage)| storage)
                .collect();
            builder.ssa_emission.transported_phis = ssa
                .phis
                .values()
                .flatten()
                .map(|phi| phi.output)
                .filter(|output| round != 2 || output.0 % 2 == 0)
                .collect();
            for _ in 0..12 {
                // Grow a web around a copy: one end of it, both ends, or a
                // value the copy has nothing to do with.
                let copy = ssa.out_of_ssa_copies[rng.below(ssa.out_of_ssa_copies.len())];
                let mut web = BTreeMap::new();
                let hold = |value: SsaValueId, web: &mut BTreeMap<SsaStorageKey, LaneUnit>| {
                    let unit = builder.lane_unit(value);
                    web.entry(unit.0).or_insert(unit);
                };
                match rng.below(4) {
                    0 => hold(copy.source, &mut web),
                    1 => hold(copy.destination, &mut web),
                    2 => {
                        hold(copy.source, &mut web);
                        hold(copy.destination, &mut web);
                    }
                    _ => {}
                }
                for _ in 0..rng.below(3) {
                    hold(SsaValueId(rng.below(ssa.values.len()) as u32), &mut web);
                }
                if web.is_empty() {
                    continue;
                }
                let in_web = |value: SsaValueId| {
                    let unit = builder.lane_unit(value);
                    web.get(&unit.0) == Some(&unit)
                };
                holds_both_ends += usize::from(in_web(copy.source) && in_web(copy.destination));
                *(if web.len() > 1 {
                    &mut several_lanes
                } else {
                    &mut one_lane
                }) += 1;
                let by_lanes = builder.lane_web_is_crossed_by_a_copy(&web);
                assert_eq!(
                    by_lanes,
                    builder.lane_web_is_crossed_by_a_copy_by_scan(&web),
                    "seed {seed}, round {round}, web {web:?}"
                );
                *(if by_lanes { &mut crossed } else { &mut closed }) += 1;
            }
        }
    }
    assert!(
        crossed > 2000
            && closed > 2000
            && several_lanes > 2500
            && one_lane > 1700
            && holds_both_ends > 1900
            && functions > 130,
        "crossed {crossed}, closed {closed}; {several_lanes} webs of several lanes, {one_lane} \
         of one; {holds_both_ends} hold both ends of their copy; {functions} functions with \
         copies"
    );
}

/// A unit is judged once. A write that names a unit of a write that was
/// declined is not a second chance, even where closing it on its own would
/// succeed: here the first of two whole writes has no names, so growing a web
/// from the second alone would step over it and close.
#[test]
fn a_write_that_names_a_unit_of_a_declined_write_is_not_tried_again() {
    use crate::midend::builder::ssa_test_support::{add, c, copy, func, reg, ret, uni};
    // Two whole writes of a register that a byte read cuts into two lanes.
    let pcode = func(vec![vec![
        copy(reg(0, 4), c(1, 4)),
        add(reg(0, 4), reg(0, 4), c(1, 4)),
        copy(uni(0, 1), reg(0, 1)),
        ret(),
    ]]);
    let options = MlilPreviewOptions::default();
    let webs = |first_write_is_named: bool| {
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let writes: Vec<Vec<SsaAccessPiece>> = builder
            .scalar_ssa
            .operation_outputs
            .values()
            .filter(|pieces| pieces.len() > 1)
            .cloned()
            .collect();
        assert_eq!(writes.len(), 2, "two writes of two lanes each");
        assert!(writes.iter().all(|pieces| pieces.len() == 2));
        let lanes: Vec<SsaStorageKey> = writes[0]
            .iter()
            .map(|piece| builder.scalar_ssa.values[piece.value.0 as usize].storage)
            .collect();
        // One high variable per lane: both writes name the same two units.
        let ssa = std::rc::Rc::make_mut(&mut builder.scalar_ssa);
        for at in 0..ssa.values.len() {
            let lane = lanes
                .iter()
                .position(|lane| *lane == ssa.values[at].storage)
                .unwrap_or(lanes.len());
            ssa.value_high_variables[at] = SsaHighVariableId(lane as u32);
        }
        builder.ssa_emission.storages = lanes.iter().copied().collect();
        for (write, pieces) in writes.iter().enumerate() {
            if write == 0 && !first_write_is_named {
                continue;
            }
            for (lane, piece) in pieces.iter().enumerate() {
                builder
                    .ssa_emission
                    .bindings
                    .insert(piece.value, format!("write{write}_lane{lane}"));
            }
        }
        builder.prepare_ssa_lane_webs();
        (
            builder.ssa_emission.lane_webs.len(),
            builder.ssa_emission.lane_views.len(),
        )
    };
    // Named, the two writes are one web of four values.
    assert_eq!(webs(true), (1, 4));
    // Unnamed, the first write is declined, and the second with it.
    assert_eq!(webs(false), (0, 0));
}
