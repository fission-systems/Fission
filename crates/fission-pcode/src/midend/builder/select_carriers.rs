//! A variable of its own that brings each edge's value to a merge.
//!
//! Where no variable of the first lowering can bring a merged value (see
//! `merge_selects.rs` and `inline_selects.rs`), a new one is assigned after
//! every write that reaches the merge. Nothing else reads it, so an assignment
//! may stand anywhere, and the last one a path runs is that of the write that
//! reaches the merge.
use super::merge_selects::{MergeSelect, any_subexpr, has_call, stmt_address};
use super::split_joins::{CopyPlace, LoweredBodies, SplitJoinCopy};
use super::*;

/// A new variable, and the register whose value it carries.
#[derive(Debug, Clone)]
pub(super) struct Carrier {
    pub(super) binding: PreHirBinding,
    pub(super) storage: Varnode,
    pub(super) copies: Vec<SplitJoinCopy>,
}

impl Carrier {
    pub(super) fn read(&self) -> PreHirExpr {
        PreHirExpr::Var(self.binding.name.clone())
    }
}

/// The block a copy stands in, where in it, and the value it copies.
type PlacedValue = (usize, CopyPlace, PreHirExpr);

/// Names no variable of the first lowering has.
pub(super) struct CarrierNames {
    next_id: u32,
}

impl<'a> PreviewBuilder<'a> {
    pub(super) fn carrier_names(&self) -> CarrierNames {
        CarrierNames {
            next_id: self.temp_next_id,
        }
    }

    /// The carrier of every one of `selects`, which choose between the same
    /// writes. `None` when a path brings a value that cannot be copied.
    pub(super) fn carrier_of(
        &self,
        selects: &[&MergeSelect],
        names: &mut CarrierNames,
        bodies: &LoweredBodies,
    ) -> Option<Carrier> {
        let places = self.places_to_copy(selects, bodies)?;
        let storage = selects.first()?.storage.clone();
        let binding = self.carrier_binding(self.carrier_type(selects, &places)?, names);
        let copies = places
            .into_iter()
            .map(|(block, place, value)| SplitJoinCopy {
                block,
                place,
                join: binding.name.clone(),
                value,
            })
            .collect();
        Some(Carrier {
            binding,
            storage,
            copies,
        })
    }

    /// A variable of type `ty` under a name nothing has.
    pub(super) fn carrier_binding(&self, ty: NirType, names: &mut CarrierNames) -> PreHirBinding {
        let name = loop {
            let name = next_temp_name(&ty, &mut names.next_id);
            if !self.binding_name_exists(&name) {
                break name;
            }
        };
        PreHirBinding {
            name,
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    /// Every copy the carrier of `selects` needs, each once. `None` as well when
    /// two of them would put different values at one place.
    fn places_to_copy(
        &self,
        selects: &[&MergeSelect],
        bodies: &LoweredBodies,
    ) -> Option<Vec<PlacedValue>> {
        let edges = (selects.iter())
            .flat_map(|select| select.incoming.iter().map(move |edge| (select, edge)));
        let places: Vec<Vec<PlacedValue>> = edges
            .map(|(select, edge)| self.carried_on_edge(select, edge, bodies))
            .collect::<Option<_>>()?;
        let mut distinct: Vec<PlacedValue> = Vec::new();
        for placed in places.into_iter().flatten() {
            let same_place = (distinct.iter())
                .find(|(block, place, _)| (*block, place) == (placed.0, &placed.1));
            match same_place {
                Some((_, _, value)) if *value != placed.2 => return None,
                Some(_) => {}
                None => distinct.push(placed),
            }
        }
        Some(distinct)
    }

    /// Floating point stays what it is; anything else is as wide as the widest
    /// value it is given.
    fn carrier_type(&self, selects: &[&MergeSelect], places: &[PlacedValue]) -> Option<NirType> {
        let types: Vec<NirType> = places
            .iter()
            .map(|(_, _, value)| self.lowered_type(value))
            .collect();
        if types.iter().any(|ty| matches!(ty, NirType::Float { .. })) {
            return types
                .iter()
                .all(|ty| *ty == types[0])
                .then(|| types[0].clone());
        }
        let mut width = selects.first()?.storage.size;
        for ty in &types {
            width = width.max(u32::try_from(self.nir_type_byte_size(ty)?).ok()?);
        }
        Some(type_from_size(width, false))
    }

    /// Where the value an edge brings is copied, and as what.
    fn carried_on_edge(
        &self,
        select: &MergeSelect,
        edge: &(usize, PreHirExpr),
        bodies: &LoweredBodies,
    ) -> Option<Vec<PlacedValue>> {
        let (pred, value) = edge;
        if let Some(write) = self.carrier_at_end(*pred, &select.storage, bodies) {
            return Some(vec![(
                *pred,
                CopyPlace::End,
                self.carried_value(select, &write),
            )]);
        }
        let is_movable = self.is_movable(value);
        if is_movable && self.holds_at_end(edge, &select.storage, bodies) {
            return Some(vec![(*pred, CopyPlace::End, value.clone())]);
        }
        let sites = self.writes_reaching_end(*pred, &select.storage)?;
        let is_only_write = sites.len() == 1;
        sites
            .into_iter()
            .map(|(block_idx, op_idx)| {
                let site = LoweringSite { block_idx, op_idx };
                if let Some(write) = self.emitted_write(site, &select.storage, bodies) {
                    let value = self.carried_value(select, &write);
                    return Some((block_idx, CopyPlace::After(write.name), value));
                }
                (is_only_write
                    && is_movable
                    && self.position_of_write(site, &bodies[block_idx]).is_some())
                .then(|| (block_idx, CopyPlace::At(site), value.clone()))
            })
            .collect()
    }

    /// Whether `value` may be computed once more at another place: it calls
    /// nothing, and has no select that was not looked at there.
    fn is_movable(&self, value: &PreHirExpr) -> bool {
        !has_call(value) && !any_subexpr(value, &|expr| matches!(expr, PreHirExpr::Select { .. }))
    }

    /// Where in `body` the write at `site` belongs, if the statements around
    /// it tell. Each one of its own instruction must be known to run before it
    /// or after it.
    pub(super) fn position_of_write(
        &self,
        site: LoweringSite,
        body: &[PreHirStmt],
    ) -> Option<usize> {
        let address = self.pcode.blocks[site.block_idx].ops[site.op_idx].address;
        let is_placed = |stmt: &PreHirStmt| match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => matches!(
                self.is_emitted_around(name, site),
                (true, false) | (false, true)
            ),
            _ => false,
        };
        let mut own = body
            .iter()
            .filter(|stmt| stmt_address(stmt) == Some(address));
        if !own.all(is_placed) {
            return None;
        }
        let at = body
            .iter()
            .rposition(|stmt| self.runs_before(stmt, site))
            .map_or(0, |at| at + 1);
        body.get(at)
            .is_none_or(|next| stmt_address(next).is_some())
            .then_some(at)
    }
}
