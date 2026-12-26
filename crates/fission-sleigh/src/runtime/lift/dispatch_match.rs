use super::jump_table::{clears_only_low_pointer_bit, const_value};
use super::*;
use std::collections::HashMap;

/// What a varnode holds at a point in a block, as far as a jump table needs.
///
/// Two constants, not an expression tree. A tree is the obvious way to write
/// this and it is exponential: every read of a value clones it, so a block
/// with a long chain of adds doubles the term count per link. It survived
/// `BZ2_decompress`'s eight-deep dispatcher and made a 20-function batch of
/// `bash` take longer than two minutes where the whole binary used to take
/// eighty seconds.
///
/// A dispatch only ever needs two facts, and both are constants: which address
/// the table was read from, and what the loaded entry is a displacement from.
/// Carrying just those makes each p-code op O(1) and the whole scan linear.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Dispatch {
    /// Constants added into this value. `None` once anything unknown is mixed
    /// in -- an index, a register the block did not write.
    pub(super) added_const: Option<u64>,
    /// If this value was loaded from memory, the constant in the address it
    /// was loaded from: the table's own address.
    pub(super) table: Option<u64>,
    /// What an unknown value was multiplied by on the way into this one -- the
    /// stride of an index.
    index_scale: Option<u64>,
    /// The stride the table load was indexed by, carried past the load so the
    /// reader can insist it matches the entry width.
    pub(super) table_scale: Option<u64>,
    /// The block input the index came from: the one register this value read
    /// that neither the block nor its entry state fixes. A table read is
    /// bounded by a compare on it, and the reader needs to know which.
    pub(super) index_source: Option<VarnodeKey>,
    /// The table offset is `index_source` itself, scaled at most once: it was
    /// not looked up in another table or added to itself on the way. Only
    /// then does a range check on `index_source` also count the entries.
    pub(super) index_exact: bool,
    /// Computed from a value read from memory, so as an index it is no longer
    /// the register the load was addressed by.
    loaded: bool,
    /// Width in bytes of the load that read the table entry.
    pub(super) entry_width: Option<u32>,
    /// How the loaded entry was widened before use: `Some(true)` sign-,
    /// `Some(false)` zero-extended. A narrow entry means nothing without it.
    pub(super) entry_signed: Option<bool>,
    /// What the loaded entry was multiplied by before the base was added back
    /// (`add x, base, w, lsl #2` scales a byte entry by four).
    pub(super) entry_scale: Option<u64>,
    /// The absolute table target has its low (ARM/Thumb mode) bit cleared
    /// before the indirect branch.
    pub(super) target_clears_low_bit: bool,
    /// Produced by something the reader does not model: an `and`, a partial
    /// read it cannot place, a load from an unknown address. The one supported
    /// mask is the low pointer bit on an absolute table target. As an index it
    /// is still an index -- scaled, it starts a fresh stride -- but as an
    /// *addend* it is an unknown amount, never zero. Without this flag a
    /// default value meant both "nothing was added" and "something was",
    /// and `target = entry + base + (x & 0xf0)` read as `entry + base`.
    pub(super) opaque: bool,
}

impl Dispatch {
    /// A value nothing is known about.
    fn opaque() -> Self {
        Dispatch {
            opaque: true,
            ..Dispatch::default()
        }
    }

    /// A constant and nothing else: no index, no loaded entry.
    fn is_plain_constant(&self) -> bool {
        self.added_const.is_some()
            && self.table.is_none()
            && self.index_source.is_none()
            && self.index_scale.is_none()
            && !self.target_clears_low_bit
            && !self.opaque
    }
}

/// `(space, offset, size)` of a varnode, small enough to keep `Dispatch` `Copy`.
pub(super) type VarnodeKey = (u64, u64, u32);

pub(super) fn varnode_key(vn: &Varnode) -> VarnodeKey {
    (vn.space_id, vn.offset, vn.size)
}

pub(super) fn overlaps(a: VarnodeKey, b: VarnodeKey) -> bool {
    a.0 == b.0
        && a.1 < b.1.saturating_add(u64::from(b.2))
        && b.1 < a.1.saturating_add(u64::from(a.2))
}

/// Symbolically evaluate a block forward and report what its `BranchInd` jumps
/// through, as `(table address, displacement base)`.
///
/// Forward evaluation rather than a definition map, because a definition map
/// cannot express this: SLEIGH's unique space reuses the same offset many
/// times inside one block, so a map keyed by `(space, offset)` makes an
/// instruction's temporary alias every other instruction's temporary -- on
/// `BZ2_decompress`'s dispatcher the branch target's "definition" was an
/// `IntAdd` whose own input resolved back to itself, and the walk spun until
/// its depth limit. Evaluating in order resolves each temporary at the moment
/// it is written, so the aliasing never arises.
pub(super) fn dispatch_at_branch(ops: &[PcodeOp]) -> Option<Dispatch> {
    dispatch_at_branch_with(ops, None, &|_| None)
}

/// [`dispatch_at_branch`], with what the block's inputs hold on entry.
///
/// `entry_value` answers for a varnode the block reads before writing any
/// byte of it: the constant it holds on every path into the block, or `None`.
/// A compiler hoists a jump table's address out of the loop that dispatches
/// through it (`lea rdx,[rip+TABLE]` before the loop, `movsxd r,[rdx+i*4];
/// add r,rdx; jmp r` inside), and the block-local evaluation alone then sees
/// an unknown register where the table's address is.
///
/// `little_endian`, when given, also lets a read of the low bytes of a loaded
/// table entry keep the entry: AArch64 widens an `ldrh` into `x2` and then
/// reads `w2`'s low half for `sxth`. Which bytes are the low ones depends on
/// the byte order, so without it a partial read knows nothing.
pub(super) fn dispatch_at_branch_with(
    ops: &[PcodeOp],
    little_endian: Option<bool>,
    entry_value: &dyn Fn(&Varnode) -> Option<u64>,
) -> Option<Dispatch> {
    let mut env: HashMap<VarnodeKey, Dispatch> = HashMap::new();
    // Every write so far, in order: a read sees the last write that touched
    // any of its bytes, and an entry value is only the value of storage no op
    // before the read has touched.
    let mut written: Vec<VarnodeKey> = Vec::new();
    let read = |env: &HashMap<VarnodeKey, Dispatch>, written: &[VarnodeKey], vn: &Varnode| {
        if let Some(value) = const_value(vn) {
            return Dispatch {
                added_const: Some(value),
                ..Dispatch::default()
            };
        }
        let key = varnode_key(vn);
        let Some(last) = written.iter().rev().find(|w| overlaps(**w, key)).copied() else {
            if let Some(value) = entry_value(vn) {
                return Dispatch {
                    added_const: Some(value),
                    ..Dispatch::default()
                };
            }
            return Dispatch {
                index_source: Some(key),
                index_exact: true,
                ..Dispatch::default()
            };
        };
        let value = env.get(&last).copied().unwrap_or_default();
        if last == key {
            return value;
        }
        // The low bytes of a widened table entry are still the entry, as long
        // as none of its own bytes are cut off. Nothing else survives a
        // partial read: an address cut short is some other number.
        let low_part = match little_endian {
            Some(true) => key.1 == last.1,
            Some(false) => {
                key.1.checked_add(u64::from(key.2)) == last.1.checked_add(u64::from(last.2))
            }
            None => false,
        };
        let contained = key.1 >= last.1
            && key.1.saturating_add(u64::from(key.2)) <= last.1.saturating_add(u64::from(last.2));
        match value.entry_width {
            Some(width)
                if low_part
                    && contained
                    && value.table.is_some()
                    && value.added_const.is_none()
                    && value.entry_scale.is_none()
                    && key.2 >= width =>
            {
                Dispatch {
                    // Cut back to its own width, the entry's earlier widening
                    // no longer says how it will be widened next.
                    entry_signed: (key.2 > width).then_some(value.entry_signed).flatten(),
                    ..value
                }
            }
            _ => Dispatch::opaque(),
        }
    };
    // An unknown with nothing known about it: an index, before any scaling.
    let bare_unknown =
        |d: &Dispatch| d.added_const.is_none() && d.table.is_none() && d.index_scale.is_none();

    for op in ops {
        if op.opcode == PcodeOpcode::BranchInd {
            return op.inputs.first().map(|target| read(&env, &written, target));
        }
        let Some(output) = &op.output else {
            continue;
        };
        let value = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => op
                .inputs
                .first()
                .map(|input| read(&env, &written, input))
                .unwrap_or_default(),
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let mut value = op
                    .inputs
                    .first()
                    .map(|input| read(&env, &written, input))
                    .unwrap_or_default();
                // The first widening of a loaded entry, before it is scaled,
                // is how the entry is read: `movsxd` signed, `ldrb` unsigned.
                if value.table.is_some()
                    && value.entry_signed.is_none()
                    && value.entry_scale.is_none()
                {
                    value.entry_signed = Some(op.opcode == PcodeOpcode::IntSExt);
                }
                value
            }
            PcodeOpcode::IntAdd if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                // The side that carries the loaded entry carries its facts.
                let (entry, other) = if lhs.table.is_some() {
                    (lhs, rhs)
                } else {
                    (rhs, lhs)
                };
                // Once an entry is loaded, the only thing a dispatch adds to
                // it is the constant its displacements are from. Anything
                // else -- an unknown register, a masked value, a second load
                // -- is an amount the table does not say, and the target is
                // unknown.
                if lhs.opaque
                    || rhs.opaque
                    || lhs.target_clears_low_bit
                    || rhs.target_clears_low_bit
                    || entry.table.is_some() && !other.is_plain_constant()
                {
                    Dispatch::opaque()
                } else {
                    Dispatch {
                        added_const: match (lhs.added_const, rhs.added_const) {
                            (Some(a), Some(b)) => Some(a.wrapping_add(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        },
                        table: lhs.table.or(rhs.table),
                        // `[base + index]` with no multiply is a stride of one.
                        index_scale: lhs.index_scale.or(rhs.index_scale).or_else(|| {
                            (bare_unknown(&lhs) && lhs.index_source.is_some()
                                || bare_unknown(&rhs) && rhs.index_source.is_some())
                            .then_some(1)
                        }),
                        table_scale: lhs.table_scale.or(rhs.table_scale),
                        index_source: match (lhs.index_source, rhs.index_source) {
                            (Some(a), None) | (None, Some(a)) => Some(a),
                            (Some(a), Some(b)) if a == b => Some(a),
                            _ => None,
                        },
                        entry_width: entry.entry_width,
                        entry_signed: entry.entry_signed,
                        entry_scale: entry.entry_scale,
                        target_clears_low_bit: false,
                        opaque: false,
                        // One side indexes, unchanged; `x + x` doubles it.
                        index_exact: match (lhs.index_source, rhs.index_source) {
                            (Some(_), None) => lhs.index_exact,
                            (None, Some(_)) => rhs.index_exact,
                            _ => false,
                        },
                        loaded: lhs.loaded || rhs.loaded,
                    }
                }
            }
            PcodeOpcode::Int2Comp if op.inputs.len() == 1 => {
                let input = read(&env, &written, &op.inputs[0]);
                match (input.is_plain_constant(), input.added_const) {
                    (true, Some(value)) => {
                        let width_bits = output.size.saturating_mul(8).min(64);
                        let width_mask = if width_bits == 64 {
                            u64::MAX
                        } else {
                            (1u64 << width_bits) - 1
                        };
                        Dispatch {
                            added_const: Some(value.wrapping_neg() & width_mask),
                            ..Dispatch::default()
                        }
                    }
                    _ => Dispatch::opaque(),
                }
            }
            PcodeOpcode::IntAnd if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                let clears_low_bit = |mask: &Varnode, mask_val: Dispatch| {
                    let width_bits = mask.size.saturating_mul(8).min(64);
                    let width_mask = if width_bits == 64 {
                        u64::MAX
                    } else {
                        (1u64 << width_bits) - 1
                    };
                    clears_only_low_pointer_bit(mask)
                        || (mask_val.is_plain_constant()
                            && mask_val
                                .added_const
                                .is_some_and(|v| (v & width_mask) | 1 == width_mask))
                };
                let is_absolute_table_target =
                    |value: Dispatch, mask: &Varnode, mask_val: Dispatch| {
                        value.table.is_some()
                            && value.added_const.is_none()
                            && value.entry_scale.is_none()
                            && !value.opaque
                            && clears_low_bit(mask, mask_val)
                    };
                if lhs.is_plain_constant() && rhs.is_plain_constant() {
                    if let (Some(a), Some(b)) = (lhs.added_const, rhs.added_const) {
                        Dispatch {
                            added_const: Some(a & b),
                            ..Dispatch::default()
                        }
                    } else {
                        Dispatch::opaque()
                    }
                } else if is_absolute_table_target(lhs, &op.inputs[1], rhs) {
                    Dispatch {
                        target_clears_low_bit: true,
                        ..lhs
                    }
                } else if is_absolute_table_target(rhs, &op.inputs[0], lhs) {
                    Dispatch {
                        target_clears_low_bit: true,
                        ..rhs
                    }
                } else if !lhs.opaque
                    && lhs.table.is_none()
                    && lhs.index_source.is_some()
                    && rhs.is_plain_constant()
                {
                    // Index mask (e.g. `a & 7` for `a % 8`): stays an index,
                    // never a plain constant or opaque addend.
                    Dispatch {
                        index_exact: false,
                        ..lhs
                    }
                } else if !rhs.opaque
                    && rhs.table.is_none()
                    && rhs.index_source.is_some()
                    && lhs.is_plain_constant()
                {
                    Dispatch {
                        index_exact: false,
                        ..rhs
                    }
                } else {
                    Dispatch::opaque()
                }
            }
            // Scaling appears even when it scales by one: an `[base + index*1]`
            // address lifts to an `IntMult` by the constant 1, and treating
            // that as opaque hid the table's address behind an unknown -- which
            // is what it did on `BZ2_decompress`.
            PcodeOpcode::IntMult | PcodeOpcode::IntLeft if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                let factor = |value: u64| match op.opcode {
                    PcodeOpcode::IntMult => Some(value),
                    _ => (value <= 6).then(|| 1u64 << value),
                };
                match (lhs.added_const, rhs.added_const) {
                    (Some(a), Some(b)) => Dispatch {
                        added_const: match op.opcode {
                            PcodeOpcode::IntMult => Some(a.wrapping_mul(b)),
                            _ => (b < 64).then(|| a.wrapping_shl(b as u32)),
                        },
                        ..Dispatch::default()
                    },
                    // A loaded value scaled by a constant is one of two
                    // things, and only what follows says which: an entry
                    // scaled before the base is added back
                    // (`add x, BASE, w, lsl #2`), or an index read from memory
                    // and scaled into the next table's address (`movzx eax,
                    // byte [rdi+0x28]; jmp [TABLE + rax*8]`). Carry both; the
                    // next load starts a fresh value from the index stride.
                    (None, Some(k)) if lhs.table.is_some() && lhs.entry_scale.is_none() => {
                        Dispatch {
                            entry_scale: factor(k),
                            index_scale: match op.opcode {
                                PcodeOpcode::IntMult => Some(k),
                                _ => factor(k),
                            },
                            ..lhs
                        }
                    }
                    // An unknown scaled by a constant is an index, and its
                    // stride is what tells a table read apart from a plain
                    // pointer load: `mov rax,[rip+X]; jmp rax` has a constant
                    // address and no index at all, and used to pass as a
                    // two-case table whenever `.rodata` at X happened to hold
                    // two values pointing into the function.
                    (None, Some(k)) => Dispatch {
                        index_scale: match op.opcode {
                            PcodeOpcode::IntMult => Some(k),
                            _ => factor(k).map(|f| lhs.index_scale.unwrap_or(1).wrapping_mul(f)),
                        },
                        index_source: lhs.index_source,
                        index_exact: lhs.index_exact && lhs.index_scale.is_none(),
                        loaded: lhs.loaded,
                        ..Dispatch::default()
                    },
                    (Some(k), None) if op.opcode == PcodeOpcode::IntMult => Dispatch {
                        index_scale: Some(k),
                        index_source: rhs.index_source,
                        index_exact: rhs.index_exact && rhs.index_scale.is_none(),
                        loaded: rhs.loaded,
                        ..Dispatch::default()
                    },
                    _ => Dispatch::opaque(),
                }
            }
            // `Load`'s first input is the space id, the second the address.
            PcodeOpcode::Load if op.inputs.len() == 2 => {
                let addr = read(&env, &written, &op.inputs[1]);
                if addr.opaque {
                    Dispatch::opaque()
                } else {
                    Dispatch {
                        table: addr.added_const,
                        table_scale: addr.index_scale,
                        index_source: addr.index_source,
                        index_exact: addr.index_exact && !addr.loaded,
                        loaded: true,
                        entry_width: Some(output.size),
                        ..Dispatch::default()
                    }
                }
            }
            _ => Dispatch::opaque(),
        };
        written.push(varnode_key(output));
        env.insert(varnode_key(output), value);
    }
    None
}
