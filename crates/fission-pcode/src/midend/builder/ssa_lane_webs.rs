//! One binding for a register range that is only ever written whole.
//!
//! Scalar SSA splits a register at every boundary any access in the function
//! uses (`StorageLayout`): one `cmp eax, 8` and one `test al, al` cut RAX
//! into the lanes `[0,1)`, `[1,4)` and `[4,8)` everywhere in the function.
//! The plan then names each lane on its own, so a loop index that the
//! machine code keeps in one 64-bit register prints as three lane variables,
//! reassembled at every read (`a | (b % 0x1000000) << 8 | c << 32`) and
//! split again after every write.
//!
//! The lanes need separate names only when they can hold values from
//! different writes. A *lane web* is a set of (storage, high variable)
//! units, one per lane of a contiguous range `R`, such that every emitted
//! value of every unit is
//!
//! - written by an operation whose output is exactly `R` (all lanes at once,
//!   each lane's piece belonging to the web), or
//! - a phi in a block where every lane of `R` has a phi that belongs to the
//!   web,
//!
//! and no out-of-SSA copy crosses the web's boundary. Then every assignment
//! of any lane variable assigns all of them together, so at every point the
//! lane variables hold the lanes of one value; naming that value once, as
//! wide as `R`, and reading a lane as a shifted truncation of it is exact.
//! A partial write (`mov al, ..`), an entry value, or a copy from outside
//! leaves the units on their own names, as before.
use super::ssa_emission::{ssa_piece_type, ssa_piece_view};
use super::*;
use fission_midend_core::ir::SsaHighVariableId;
use std::collections::{BTreeMap, BTreeSet};

/// Where one value's lane sits inside its lane web's binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SsaLaneView {
    /// Index of the web; values of one web share one binding.
    pub web: u32,
    /// Address-order byte offset of the lane inside the web's range.
    pub byte_offset: u32,
    /// Byte size of the web's whole range (and of its binding).
    pub web_size: u32,
}

type LaneUnit = (SsaStorageKey, SsaHighVariableId);

impl<'a> PreviewBuilder<'a> {
    /// Find the lane webs among the emitted units and give each one binding.
    ///
    /// Runs after every emitted storage has its per-unit bindings and before
    /// multi-piece writes get theirs: a web's writes are named by the web.
    pub(super) fn prepare_ssa_lane_webs(&mut self) {
        let mut declined: BTreeSet<LaneUnit> = BTreeSet::new();
        let mut webbed: BTreeSet<LaneUnit> = BTreeSet::new();
        let scalar_ssa = std::rc::Rc::clone(&self.scalar_ssa);
        for seed in scalar_ssa
            .operation_outputs
            .values()
            .filter(|pieces| pieces.len() > 1)
        {
            if seed.iter().any(|piece| {
                let unit = self.lane_unit(piece.value);
                declined.contains(&unit) || webbed.contains(&unit)
            }) {
                continue;
            }
            match self.close_lane_web(seed) {
                Some(web) => {
                    webbed.extend(web.values().map(|(storage, high)| (*storage, *high)));
                    self.bind_lane_web(&web);
                }
                None => declined.extend(seed.iter().map(|piece| self.lane_unit(piece.value))),
            }
        }
    }

    fn lane_unit(&self, value: SsaValueId) -> LaneUnit {
        (
            self.scalar_ssa.values[value.0 as usize].storage,
            self.scalar_ssa.value_high_variables[value.0 as usize],
        )
    }

    /// The web grown from one multi-piece write, keyed by lane storage, or
    /// `None` when some member breaks the lane-web conditions.
    fn close_lane_web(
        &self,
        seed: &[SsaAccessPiece],
    ) -> Option<BTreeMap<SsaStorageKey, (SsaStorageKey, SsaHighVariableId)>> {
        let lanes: Vec<SsaStorageKey> = seed
            .iter()
            .map(|piece| self.scalar_ssa.values[piece.value.0 as usize].storage)
            .collect();
        // Contiguous, emitted, and every piece named.
        if lanes.windows(2).any(|pair| {
            pair[0].space_id != pair[1].space_id
                || pair[0].offset + u64::from(pair[0].size) != pair[1].offset
        }) || lanes
            .iter()
            .any(|lane| !self.ssa_emission.storages.contains(lane))
            || seed
                .iter()
                .any(|piece| !self.ssa_emission.bindings.contains_key(&piece.value))
        {
            return None;
        }
        let mut web: BTreeMap<SsaStorageKey, (SsaStorageKey, SsaHighVariableId)> = BTreeMap::new();
        let mut pending: Vec<LaneUnit> = Vec::new();
        let admit = |value: SsaValueId,
                     web: &mut BTreeMap<SsaStorageKey, LaneUnit>,
                     pending: &mut Vec<LaneUnit>|
         -> Option<()> {
            if !self.ssa_emission.bindings.contains_key(&value) {
                return None;
            }
            let unit = self.lane_unit(value);
            match web.get(&unit.0) {
                Some(existing) if *existing == unit => Some(()),
                // One lane cannot hold two high variables under one name.
                Some(_) => None,
                None => {
                    web.insert(unit.0, unit);
                    pending.push(unit);
                    Some(())
                }
            }
        };
        for piece in seed {
            admit(piece.value, &mut web, &mut pending)?;
        }
        let use_index = self.ssa_use_index();
        while let Some((storage, high)) = pending.pop() {
            for value in use_index.values_of(&self.scalar_ssa, storage) {
                if value.storage != storage
                    || self.scalar_ssa.value_high_variables[value.id.0 as usize] != high
                    || !self.ssa_emission.bindings.contains_key(&value.id)
                {
                    continue;
                }
                match value.definition {
                    SsaValueDefinition::Input => return None,
                    SsaValueDefinition::Operation(site) => {
                        let pieces = self.scalar_ssa.operation_outputs.get(&site)?;
                        if pieces.len() != lanes.len()
                            || pieces.iter().zip(&lanes).any(|(piece, lane)| {
                                self.scalar_ssa.values[piece.value.0 as usize].storage != *lane
                            })
                        {
                            return None;
                        }
                        for piece in pieces {
                            admit(piece.value, &mut web, &mut pending)?;
                        }
                    }
                    SsaValueDefinition::Phi { block } => {
                        let phis = self.scalar_ssa.phis.get(&block)?;
                        for lane in &lanes {
                            let phi = phis.iter().find(|phi| phi.storage == *lane)?;
                            admit(phi.output, &mut web, &mut pending)?;
                        }
                    }
                }
            }
        }
        if web.len() != lanes.len() {
            return None;
        }
        let crossed = self.lane_web_is_crossed_by_a_copy(&web);
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            crossed,
            self.lane_web_is_crossed_by_a_copy_by_scan(&web),
            "a copy across the web's boundary touches one of its lanes"
        );
        if crossed {
            return None;
        }
        Some(web)
    }

    /// Whether an emitted copy moves a value into or out of `web`: it would
    /// assign one lane alone.
    fn lane_web_copy_crosses(
        &self,
        web: &BTreeMap<SsaStorageKey, LaneUnit>,
        copy: &SsaOutOfSsaCopy,
    ) -> bool {
        let in_web = |value: SsaValueId| {
            let unit = self.lane_unit(value);
            web.get(&unit.0) == Some(&unit)
        };
        self.ssa_emission.storages.contains(&copy.storage)
            && self
                .ssa_emission
                .transported_phis
                .contains(&copy.destination)
            && in_web(copy.source) != in_web(copy.destination)
    }

    /// Whether some copy crosses the boundary of `web`. Such a copy moves a
    /// value of one of the web's lanes, so the copies that touch the lanes
    /// are all there is to ask.
    fn lane_web_is_crossed_by_a_copy(&self, web: &BTreeMap<SsaStorageKey, LaneUnit>) -> bool {
        let use_index = self.ssa_use_index();
        web.keys().any(|lane| {
            use_index
                .copies_at(&self.scalar_ssa, *lane)
                .any(|copy| self.lane_web_copy_crosses(web, copy))
        })
    }

    /// [`Self::lane_web_is_crossed_by_a_copy`], asked of every copy.
    #[cfg(any(test, debug_assertions))]
    fn lane_web_is_crossed_by_a_copy_by_scan(
        &self,
        web: &BTreeMap<SsaStorageKey, LaneUnit>,
    ) -> bool {
        self.scalar_ssa
            .out_of_ssa_copies
            .iter()
            .any(|copy| self.lane_web_copy_crosses(web, copy))
    }

    /// Replace the web's per-lane names with one binding as wide as the web.
    fn bind_lane_web(&mut self, web: &BTreeMap<SsaStorageKey, LaneUnit>) {
        let lanes: Vec<SsaStorageKey> = web.keys().copied().collect();
        let low = lanes[0];
        let web_size: u32 = lanes.iter().map(|lane| lane.size).sum();
        // A value belongs to the web only under its own lane's key, so the
        // lanes' values are all the candidates there are; sorted, they are in
        // the order `values` lists them (an id is a position there).
        let use_index = self.ssa_use_index();
        let mut members: Vec<SsaValueId> = lanes
            .iter()
            .flat_map(|lane| use_index.values_of(&self.scalar_ssa, *lane))
            .filter(|value| {
                web.get(&value.storage)
                    == Some(&(
                        value.storage,
                        self.scalar_ssa.value_high_variables[value.id.0 as usize],
                    ))
                    && self.ssa_emission.bindings.contains_key(&value.id)
            })
            .map(|value| value.id)
            .collect();
        members.sort_unstable();
        let preserves_load = members.iter().any(|member| {
            matches!(
                self.scalar_ssa.values[member.0 as usize].definition,
                SsaValueDefinition::Operation(site)
                    if self.pcode.blocks[site.block as usize].ops[site.op as usize].opcode
                        == PcodeOpcode::Load
            )
        });
        // The lane names belong to these units alone (one name per unit).
        for member in &members {
            if let Some(name) = self.ssa_emission.bindings.get(member) {
                self.temps.remove(name);
            }
        }
        let ty = ssa_piece_type(web_size);
        let name = self
            .sla_hw_name(low.offset, web_size)
            .filter(|name| !self.binding_name_exists(name))
            .unwrap_or_else(|| self.next_unused_temp_binding_name(&ty));
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(if preserves_load {
                    NirBindingOrigin::TempPreserved
                } else {
                    NirBindingOrigin::Temp
                }),
                initializer: None,
            },
        );
        self.record_register_origin(&name, low.offset, web_size);
        let index = self.ssa_emission.lane_webs.len() as u32;
        self.ssa_emission.lane_webs.push(name.clone());
        for member in members {
            let storage = self.scalar_ssa.values[member.0 as usize].storage;
            self.ssa_emission.bindings.insert(member, name.clone());
            self.ssa_emission.lane_views.insert(
                member,
                SsaLaneView {
                    web: index,
                    byte_offset: (storage.offset - low.offset) as u32,
                    web_size,
                },
            );
        }
    }

    /// Whether every piece of this multi-piece write belongs to a lane web:
    /// the write is then the web's own assignment and has no piece copies.
    pub(super) fn ssa_write_is_lane_web(&self, pieces: &[SsaAccessPiece]) -> bool {
        !pieces.is_empty()
            && pieces
                .iter()
                .all(|piece| self.ssa_emission.lane_views.contains_key(&piece.value))
    }

    /// The web binding of a multi-piece write that belongs to a lane web.
    pub(super) fn ssa_lane_web_write_name(&self, pieces: &[SsaAccessPiece]) -> Option<String> {
        let view = self.ssa_emission.lane_views.get(&pieces.first()?.value)?;
        self.ssa_write_is_lane_web(pieces)
            .then(|| self.ssa_emission.lane_webs[view.web as usize].clone())
    }

    /// A read whose pieces are one contiguous window of a single lane web:
    /// the web's binding itself, or a shifted truncation of it.
    pub(super) fn ssa_lane_web_read(
        &self,
        pieces: &[SsaAccessPiece],
        size: u32,
    ) -> Option<PreHirExpr> {
        let first = self.ssa_emission.lane_views.get(&pieces.first()?.value)?;
        let start = first.byte_offset.checked_sub(pieces[0].byte_offset)?;
        for piece in pieces {
            let view = self.ssa_emission.lane_views.get(&piece.value)?;
            if view.web != first.web || view.byte_offset.checked_sub(piece.byte_offset)? != start {
                return None;
            }
        }
        if start.checked_add(size)? > first.web_size {
            return None;
        }
        Some(self.ssa_lane_window(first, start, size))
    }

    /// One lane of a web, as a piece of `size` bytes.
    pub(super) fn ssa_lane_piece(&self, value: SsaValueId, size: u32) -> Option<PreHirExpr> {
        let view = self.ssa_emission.lane_views.get(&value)?;
        Some(self.ssa_lane_window(view, view.byte_offset, size))
    }

    fn ssa_lane_window(&self, view: &SsaLaneView, start: u32, size: u32) -> PreHirExpr {
        let name = PreHirExpr::Var(self.ssa_emission.lane_webs[view.web as usize].clone());
        if start == 0 && size == view.web_size {
            return name;
        }
        let shift = self.ssa_piece_shift(view.web_size, start, size);
        let view_size = (shift / 8 + size).next_power_of_two();
        let viewed = PreHirExpr::Cast {
            ty: type_from_size(view_size, false),
            expr: Box::new(name),
        };
        let shifted = if shift == 0 {
            viewed
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(viewed),
                rhs: Box::new(PreHirExpr::Const(
                    i64::from(shift),
                    type_from_size(view_size, false),
                )),
                ty: type_from_size(view_size, false),
            }
        };
        ssa_piece_view(shifted, size)
    }
}

#[cfg(test)]
#[path = "ssa_lane_webs_tests.rs"]
mod tests;
