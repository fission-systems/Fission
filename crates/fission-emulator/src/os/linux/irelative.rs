//! The IFUNC slots of a static executable, for a caller that enters one of
//! its functions without running the program.
//!
//! `strlen`, `memcpy` and their like are reached through a GOT slot that the
//! startup code fills from an `IRELATIVE` relocation by running a resolver.
//! Unfilled, the slot points back into its own PLT entry and the call never
//! returns. `call`, `verify` and function fuzzing all skip startup.

use anyhow::Result;

use crate::core::{Emulator, RunOutcome};

const R_X86_64_IRELATIVE: u32 = 37;
const R_AARCH64_IRELATIVE: u32 = 1032;

/// Where a resolver returns to. Nothing is mapped there.
const SENTINEL: u64 = 0x0000_7FF0_F155_0000;

/// Run each resolver and fill its slot, leaving the rest of the machine as it
/// was. A dynamically linked program is left alone: its slots belong to the
/// dynamic linker.
pub fn fill_irelative_slots(emu: &mut Emulator) -> Result<()> {
    let slots = static_irelative_slots(emu);
    if slots.is_empty() {
        return Ok(());
    }

    let entry_state = emu.state.clone();
    let (pc, inst_count) = (emu.pc, emu.inst_count);
    let mut resolved = Vec::with_capacity(slots.len());
    for (slot, resolver) in slots {
        emu.state = entry_state.clone();
        emu.halt_requested = false;
        emu.exit_code = None;
        emu.exit_signal = None;
        enter(emu, resolver)?;
        // A resolver that does not return leaves its slot as it was: the call
        // that needs it then fails as before, and no other does.
        if let Ok(RunOutcome::Returned) = emu.run_until_pc(SENTINEL) {
            let target = emu.read_register_u64(emu.arch.cc.return_reg())?;
            resolved.push((slot, target));
        }
    }
    emu.state = entry_state;
    emu.pc = pc;
    emu.inst_count = inst_count;
    emu.halt_requested = false;
    emu.exit_code = None;
    emu.exit_signal = None;
    let ram = emu.state.ram_space();
    for (slot, target) in resolved {
        emu.state.write_space(ram, slot, &target.to_le_bytes())?;
    }
    Ok(())
}

fn static_irelative_slots(emu: &Emulator) -> Vec<(u64, u64)> {
    if !emu.binary.format.starts_with("ELF")
        || emu.binary.sections.iter().any(|s| s.name == ".interp")
    {
        return Vec::new();
    }
    let irelative = match emu.arch.name {
        name if name.starts_with("x86:LE:64") => R_X86_64_IRELATIVE,
        name if name.starts_with("AARCH64") => R_AARCH64_IRELATIVE,
        _ => return Vec::new(),
    };
    let bias = super::image_info::elf_load_bias(emu.binary.inner(), emu.state.pie_placement);
    emu.binary
        .inner()
        .relocations
        .iter()
        .filter(|reloc| reloc.r_type == irelative)
        .map(|reloc| runtime_slot(reloc.address, reloc.addend, bias))
        .collect()
}

/// Stop at `address`'s first instruction as if it had just been called.
fn enter(emu: &mut Emulator, address: u64) -> Result<()> {
    if let Some(link) = emu.arch.cc.return_addr_reg() {
        emu.write_register_u64(link, SENTINEL)?;
    } else {
        let sp_reg = emu.arch.sp_reg;
        let sp = (emu.read_register_u64(sp_reg)? & !0xf) - 8;
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, sp, &SENTINEL.to_le_bytes())?;
        emu.write_register_u64(sp_reg, sp)?;
    }
    emu.pc = address;
    Ok(())
}

fn runtime_slot(slot: u64, addend: i64, bias: u64) -> (u64, u64) {
    (slot.wrapping_add(bias), bias.wrapping_add_signed(addend))
}

#[test]
fn static_pie_irelative_rebases_both_slot_and_resolver() {
    let base = super::image_info::DEFAULT_PIE_BASE_64;
    assert_eq!(
        runtime_slot(0x3000, 0x1200, base),
        (base + 0x3000, base + 0x1200)
    );
    assert_eq!(runtime_slot(0x403000, 0x401200, 0), (0x403000, 0x401200));
}
