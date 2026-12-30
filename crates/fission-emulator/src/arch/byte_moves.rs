//! User operations that only move bytes, each with its shadow: SuperH's exchange of the
//! floating-point register banks and the m68k's 96-bit memory format of an extended real.

use anyhow::{Result, ensure};
use fission_pcode_ir::ir::PcodeOp;

use crate::core::Emulator;
use crate::pcode::eval::Evaluator;
use crate::shadow_ops::{
    carry_shadow_bytes, fix_run_after_write, shadow_run_lead, watch_run_after_write,
};

/// `dr0`-`dr14` and `xd0`-`xd14`, eight doubles each.
const FPR_BANK_BYTES: u64 = 64;

/// A run of bytes: its space, its offset and its length.
type Span = (u64, u64, u64);

/// Whether the user operation `name` is one of these.
pub(crate) fn handles(name: &str) -> bool {
    name == "exchangeFPRbanks" || keeps_shadow(name)
}

/// Run the user operation `name`, one that [`handles`] accepts.
pub(crate) fn run(emu: &mut Emulator, name: &str, op: &PcodeOp) -> Result<()> {
    match name {
        "exchangeFPRbanks" => exchange_fpr_banks(emu, op)?,
        // Sign and exponent in the first two bytes, two bytes that are zero, the mantissa in
        // the other eight (M68000 PRM, figure 1-14). A register holds the same without the zeros.
        "m68k_memory_from_extended" => {
            let (register, memory) = extended_operands(op, (10, 12))?;
            move_spans(
                emu,
                &[
                    (part(register, 0, 2), part(memory, 0, 2)),
                    (part(register, 2, 8), part(memory, 4, 8)),
                ],
            )?;
            let (space, offset, len) = part(memory, 2, 2);
            emu.state
                .write_space(space, offset, &vec![0; len as usize])?;
        }
        "m68k_extended_from_memory" => {
            let (memory, register) = extended_operands(op, (12, 10))?;
            move_spans(
                emu,
                &[
                    (part(memory, 0, 2), part(register, 0, 2)),
                    (part(memory, 4, 8), part(register, 2, 8)),
                ],
            )?;
        }
        _ => anyhow::bail!("{name} is not a user operation that only moves bytes"),
    }
    Ok(())
}

/// Whether the result of the user operation `name` carries the shadow of all its operands.
pub(crate) fn keeps_shadow(name: &str) -> bool {
    matches!(
        name,
        "m68k_memory_from_extended" | "m68k_extended_from_memory"
    )
}

/// `exchangeFPRbanks(changed)`: exchange FR0-FR15 with XF0-XF15 when `changed`, the change of
/// FPSCR.FR, is not zero.
fn exchange_fpr_banks(emu: &mut Emulator, op: &PcodeOp) -> Result<()> {
    let ([_, changed], None) = (op.inputs.as_slice(), &op.output) else {
        anyhow::bail!("exchangeFPRbanks takes the change of FPSCR.FR and has no result");
    };
    if Evaluator::concrete(&mut emu.state, &mut emu.solver).read_varnode_u64(changed)? == 0 {
        return Ok(());
    }
    let bank = |emu: &Emulator, first: &str| -> Result<Span> {
        let (space, offset, _) = emu.register_location(first)?;
        Ok((space, offset, FPR_BANK_BYTES))
    };
    let (front, back) = (bank(emu, "dr0")?, bank(emu, "xd0")?);
    move_spans(emu, &[(front, back), (back, front)])
}

/// The operand and the result of a format change, whose sizes must be `sizes`.
fn extended_operands(op: &PcodeOp, sizes: (u64, u64)) -> Result<(Span, Span)> {
    let ([_, from], Some(to)) = (op.inputs.as_slice(), &op.output) else {
        anyhow::bail!("an extended format change takes one value");
    };
    ensure!(
        !from.is_constant && (u64::from(from.size), u64::from(to.size)) == sizes,
        "an extended format change from {} to {} bytes",
        from.size,
        to.size
    );
    Ok((
        (from.space_id, from.offset, sizes.0),
        (to.space_id, to.offset, sizes.1),
    ))
}

fn part((space, offset, _): Span, at: u64, len: u64) -> Span {
    (space, offset + at, len)
}

/// Copy each source span to its destination. Every source is read before the first write.
fn move_spans(emu: &mut Emulator, moves: &[(Span, Span)]) -> Result<()> {
    let mut read = Vec::with_capacity(moves.len());
    for &((space, offset, len), to) in moves {
        let bytes = emu.state.read_space(space, offset, len as usize)?;
        let nodes: Vec<Option<u32>> = (0..len)
            .map(|i| emu.state.get_shadow_memory(space, offset + i))
            .collect();
        let lead = shadow_run_lead(emu, space, offset, nodes.first().copied().flatten());
        read.push((bytes, nodes, lead, to));
    }
    for (bytes, nodes, lead, (space, offset, len)) in read {
        let after = watch_run_after_write(emu, space, offset, len);
        emu.state.write_space(space, offset, &bytes)?;
        carry_shadow_bytes(emu, space, offset, &nodes, lead);
        if let Some(run) = after {
            fix_run_after_write(emu, run);
        }
    }
    Ok(())
}
