use super::tests::{op, var};
use super::{branchind_scaled_offset_table, scaled_offset_table_targets, ScaledOffsetTable};
use super::{PcodeOp, PcodeOpcode, Varnode};

/// ARM Thumb-2 `tbh [pc, r5]` at 0x8028164, as SLEIGH lifts it.
///
/// The table sits at 0x8028190 -- the instruction's address plus four --
/// and the target is `base + 2 * halfword[base + 2 * index]`. Note that
/// `t` is written three times: the table address, the loaded entry, then
/// the scaled offset. A last-write-wins definition map resolves the
/// load's own address operand to the write that comes *after* it, which
/// is why this shape needs position-aware lookup.
fn tbh_ops() -> Vec<PcodeOp> {
    let at = 0x8028164;
    let t = var(0x1b1b00, 4);
    let half = var(0x1b1f00, 2);
    let scaled = var(0x1b2300, 4);
    let pc = var(0x5c, 4);
    let base = Varnode::constant(0x8028190, 4);
    vec![
        op(
            0,
            at,
            PcodeOpcode::Copy,
            Some(t.clone()),
            vec![var(0x34, 4)],
        ),
        op(
            1,
            at,
            PcodeOpcode::IntMult,
            Some(var(0x1b1c00, 4)),
            vec![t.clone(), Varnode::constant(2, 4)],
        ),
        op(
            2,
            at,
            PcodeOpcode::IntAdd,
            Some(t.clone()),
            vec![base.clone(), var(0x1b1c00, 4)],
        ),
        op(
            3,
            at,
            PcodeOpcode::Load,
            Some(half.clone()),
            vec![Varnode::constant(3, 8), t.clone()],
        ),
        op(4, at, PcodeOpcode::IntZExt, Some(t.clone()), vec![half]),
        op(
            5,
            at,
            PcodeOpcode::IntMult,
            Some(scaled.clone()),
            vec![t, Varnode::constant(2, 4)],
        ),
        op(
            6,
            at,
            PcodeOpcode::IntAdd,
            Some(pc.clone()),
            vec![base, scaled],
        ),
        op(7, at, PcodeOpcode::BranchInd, None, vec![pc]),
    ]
}

#[test]
fn a_tbh_dispatch_is_recognised_as_a_scaled_offset_table() {
    let ops = tbh_ops();
    let target = ops.last().expect("branchind").inputs[0].clone();
    assert_eq!(
        branchind_scaled_offset_table(&ops, &target),
        Some(ScaledOffsetTable {
            table_base: 0x8028190,
            target_base: 0x8028190,
            entry_width: 2,
            scale: 2,
        })
    );
}

#[test]
fn entries_are_halved_offsets_from_the_table_base() {
    // Two entries, then a third that points back into the table itself --
    // which is the table ending and code beginning, not a case.
    let mut bytes = vec![0u8; 0x2000];
    let table_at = 0x8028190 - 0x8028164;
    let put = |bytes: &mut Vec<u8>, index: usize, value: u16| {
        bytes[table_at + index * 2..table_at + index * 2 + 2].copy_from_slice(&value.to_le_bytes());
    };
    put(&mut bytes, 0, 0x10); // -> base + 0x20
    put(&mut bytes, 1, 0x18); // -> base + 0x30
    put(&mut bytes, 2, 0x02); // -> base + 4, inside the table
    let table = ScaledOffsetTable {
        table_base: 0x8028190,
        target_base: 0x8028190,
        entry_width: 2,
        scale: 2,
    };
    assert_eq!(
        scaled_offset_table_targets(table, 0x8028164, &bytes, true, 256),
        vec![0x80281b0, 0x80281c0]
    );
}

#[test]
fn a_target_outside_the_decode_window_ends_the_walk() {
    // The window is what the caller can actually decode; an entry past it
    // is not a case this pass can hand back.
    let mut bytes = vec![0u8; 0x40];
    let table_at = 0x8028190 - 0x8028164;
    bytes[table_at..table_at + 2].copy_from_slice(&0x4000u16.to_le_bytes());
    let table = ScaledOffsetTable {
        table_base: 0x8028190,
        target_base: 0x8028190,
        entry_width: 2,
        scale: 2,
    };
    assert!(scaled_offset_table_targets(table, 0x8028164, &bytes, true, 256).is_empty());
}
