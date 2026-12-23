//! Which stack variables an address into the frame gives access to.

use super::NirBindingOrigin;

/// The locals of a frame that something other than their own name may write.
///
/// `use(&local_20)` lets the callee write `local_20` and, because the object
/// there may be a struct or an array, the slots above it: `local_18` and
/// `local_10` are its next fields. The callee may also keep the address, or find
/// it in memory (`q = &x; give(&q)`). So what is reached here is memory: a call
/// or a store through a pointer can change it.
///
/// The slots below the address are not reached: C gives no way to get from an
/// object to what precedes it.
pub struct FrameReach<'a> {
    slots: Vec<(&'a str, Option<i64>)>,
    /// Offsets from the frame pointer are negative and those from the stack
    /// pointer are not. A frame with both has no common order.
    ordered: bool,
}

impl<'a> FrameReach<'a> {
    /// The slots among `locals`, given as name and origin.
    pub fn new(locals: impl Iterator<Item = (&'a str, Option<NirBindingOrigin>)>) -> Self {
        let slots: Vec<_> = locals
            .filter_map(|(name, origin)| Some((name, frame_slot(name, origin)?)))
            .collect();
        let below = |slot: &(&str, Option<i64>)| slot.1.is_some_and(|offset| offset < 0);
        let above = |slot: &(&str, Option<i64>)| slot.1.is_some_and(|offset| offset >= 0);
        let ordered = !(slots.iter().any(below) && slots.iter().any(above));
        Self { slots, ordered }
    }

    /// Every slot: what an unknown address into the frame reaches.
    pub fn all(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.slots.iter().map(|(name, _)| *name)
    }

    /// The slots that the addresses of the variables `addressed` selects reach.
    pub fn from_addresses(
        &self,
        addressed: impl Fn(&str) -> bool,
    ) -> impl Iterator<Item = &'a str> + '_ {
        // The lowest address: `None` without one, `Some(None)` if it is unknown.
        let lowest = self
            .slots
            .iter()
            .filter(|(name, _)| addressed(name))
            .map(|(_, offset)| offset.filter(|_| self.ordered))
            .reduce(|a, b| Some(a?.min(b?)));
        self.slots
            .iter()
            .filter(move |(_, offset)| match (lowest, offset) {
                (None, _) => false,
                (Some(Some(lowest)), Some(offset)) => *offset >= lowest,
                _ => true,
            })
            .map(|(name, _)| *name)
    }
}

/// The offset of a local of this frame: `Some(None)` when it is lost, `None`
/// for a local that is not storage of this frame.
///
/// The caller owns home slots and incoming arguments, and an outgoing argument
/// belongs to its call: the address of a local does not reach them.
fn frame_slot(name: &str, origin: Option<NirBindingOrigin>) -> Option<Option<i64>> {
    match origin {
        Some(
            NirBindingOrigin::StackOffset(offset)
            | NirBindingOrigin::DerivedFromStackOffset(offset),
        ) => Some(Some(offset)),
        None | Some(NirBindingOrigin::Temp | NirBindingOrigin::TempPreserved)
            if name_is_stack_slot(name) =>
        {
            Some(None)
        }
        _ => None,
    }
}

/// Whether `name` is one the builder mints for a stack slot.
///
/// The origin alone is not enough late in the pipeline: a binding pruned by a
/// name-based liveness pass and then put back by `rescue_undeclared_bindings`
/// comes back as `Temp`, losing the one field that said it was a frame slot.
/// `local_2` -- the second half of a six-byte string `main` passes to two
/// callees -- arrives in presentation exactly that way. The prefixes are the
/// same ones `partition.rs` and `slots.rs` already key on.
pub fn name_is_stack_slot(name: &str) -> bool {
    ["local_", "stack_", "home_", "arg_out_", "ret_scaffold_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Local = (&'static str, NirBindingOrigin);

    fn slot(name: &'static str, origin: NirBindingOrigin) -> Local {
        (name, origin)
    }

    fn frame(locals: &[Local]) -> FrameReach<'static> {
        FrameReach::new(locals.iter().map(|(name, origin)| (*name, Some(*origin))))
    }

    fn reached(locals: &[Local], addressed: &str) -> Vec<&'static str> {
        frame(locals)
            .from_addresses(|name| name == addressed)
            .collect()
    }

    #[test]
    fn an_address_reaches_its_slot_and_those_above_it() {
        let locals = [
            slot("local_28", NirBindingOrigin::StackOffset(-40)),
            slot("local_20", NirBindingOrigin::StackOffset(-32)),
            slot("local_18", NirBindingOrigin::StackOffset(-24)),
            slot("home_8", NirBindingOrigin::HomeSlot(8)),
            slot("rax", NirBindingOrigin::Temp),
        ];
        assert_eq!(reached(&locals, "local_20"), ["local_20", "local_18"]);
        assert!(reached(&locals, "rax").is_empty());
        assert!(reached(&locals, "home_8").is_empty());
        assert_eq!(frame(&locals).all().count(), 3);
    }

    #[test]
    fn slots_without_a_common_order_are_all_reached() {
        let two_bases = [
            slot("local_20", NirBindingOrigin::StackOffset(-32)),
            slot("local_48", NirBindingOrigin::StackOffset(8)),
        ];
        assert_eq!(reached(&two_bases, "local_48").len(), 2);
        let lost_offset = [
            slot("local_20", NirBindingOrigin::Temp),
            slot("local_28", NirBindingOrigin::StackOffset(-40)),
        ];
        assert_eq!(reached(&lost_offset, "local_20").len(), 2);
        assert_eq!(reached(&lost_offset, "local_28").len(), 2);
    }
}
