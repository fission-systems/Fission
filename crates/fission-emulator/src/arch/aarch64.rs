//! AArch64 architectural state and operations modeled by the emulator.

use crate::core::Emulator;

/// `DCZID_EL0.BS = 4` describes a 64-byte `DC ZVA` block; `DZP = 0` permits
/// the instruction at EL0. This matches the default AArch64 profile used by
/// the reference emulator.
const DEFAULT_DCZID_EL0: u64 = 4;

pub(crate) fn initialize_cpu_state(emu: &mut Emulator) -> anyhow::Result<()> {
    emu.write_register_u64("dczid_el0", DEFAULT_DCZID_EL0)
}

/// Zero the cache-line-sized block selected by `DCZID_EL0.BS`.
pub(crate) fn data_cache_zero(emu: &mut Emulator, address: u64) {
    let dczid = emu
        .read_register_u64("dczid_el0")
        .unwrap_or(DEFAULT_DCZID_EL0);
    let block_size = 4u64 << (dczid & 0xF);
    let base = address & !(block_size - 1);
    let size = block_size as usize;
    let ram = emu.state.ram_space();
    let executable_pages = emu.state.page_map.exec_pages_in_range(base, size);
    let zeros = vec![0; size];

    if let Err(error) = emu.state.write_space(ram, base, &zeros) {
        emu.record_memory_fault("DC_ZVA", ram, base, size, error);
        return;
    }

    for page in executable_pages {
        emu.block_cache.invalidate_page(page);
    }
    if emu.observe.mem {
        emu.notify_mem(base, size as u32, true, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use crate::os::LinuxEnv;
    use crate::pcode::state::MachineState;
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    fn aarch64_emulator() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/aarch64_control_flow.elf");
        let binary = LoadedBinary::from_file(&path).expect("load test ELF");
        let mut state = MachineState::new();
        let info = crate::os::linux::loader::load_elf(&mut state, &binary).expect("ELF");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .expect("frontend")
            .into_iter()
            .next()
            .expect("sleigh");
        let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
            .expect("arch");
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
            .expect("emulator");
        emu.apply_linux_image(info).expect("image");
        emu
    }

    /// Write a recognizable pattern over `span` bytes at `start`, run `DC ZVA`
    /// at `target`, and require exactly the `block` bytes at `target`'s
    /// block-aligned base to read zero while every other byte keeps its
    /// pattern.
    fn assert_only_the_block_was_zeroed(
        emu: &mut Emulator,
        start: u64,
        span: usize,
        block: usize,
        target: u64,
    ) {
        let ram = emu.state.ram_space();
        let pattern: Vec<u8> = (0..span).map(|i| ((i as u8) | 1) ^ 0x5a).collect();
        emu.state.write_space(ram, start, &pattern).expect("write");
        data_cache_zero(emu, target);
        let base = target & !((block as u64) - 1);
        let after = emu.state.read_space(ram, start, span).expect("read");
        for (index, byte) in after.iter().enumerate() {
            let address = start + index as u64;
            if (base..base + block as u64).contains(&address) {
                assert_eq!(
                    *byte, 0,
                    "block size {block}: {address:#x} is inside the zeroed block"
                );
            } else {
                assert_eq!(
                    *byte, pattern[index],
                    "block size {block}: {address:#x} is outside the block and must be untouched"
                );
            }
        }
    }

    /// ARM ARM: `DC ZVA` zeroes the block selected by `DCZID_EL0.BS`, whose
    /// size is `4 << BS` bytes, from the block-aligned base of the operand
    /// address. The default profile here is `BS = 4` (64 bytes), and a wrong
    /// size either leaves part of the line stale or wipes a neighbour.
    #[test]
    fn dc_zva_zeroes_exactly_the_block_dczid_selects() {
        let mut emu = aarch64_emulator();
        for bs in 0..=4u64 {
            let block = 4usize << bs;
            let span = 4 * block;
            let start = emu.heap_alloc(span as u64).expect("heap");
            emu.write_register_u64("dczid_el0", bs).expect("dczid");
            // An address in the third block, deliberately misaligned.
            let target = start + 2 * block as u64 + (block as u64 / 2).max(1);
            assert_only_the_block_was_zeroed(&mut emu, start, span, block, target);
        }
    }

    /// `DCZID_EL0.DZP` is bit 4; `BS` is bits [3:0]. A model that shifts the
    /// whole register reads `BS = 4` with DZP set as a 1 MiB block.
    ///
    /// Whether an EL0 `DC ZVA` traps when `DZP = 1` is a privilege question
    /// this emulator does not model (it has no exception levels), so what is
    /// stated here is only the size field.
    #[test]
    fn dzp_does_not_change_the_block_size() {
        let mut emu = aarch64_emulator();
        let block = 64usize;
        let span = 4 * block;
        let start = emu.heap_alloc(span as u64).expect("heap");
        emu.write_register_u64("dczid_el0", 4 | (1 << 4))
            .expect("dczid");
        let target = start + 2 * block as u64 + 16;
        assert_only_the_block_was_zeroed(&mut emu, start, span, block, target);
    }

    /// The register `initialize_cpu_state` writes is the one the instruction
    /// reads: `DC ZVA` on a fresh emulator uses the 64-byte default.
    #[test]
    fn a_fresh_emulator_defaults_to_a_sixty_four_byte_block() {
        let mut emu = aarch64_emulator();
        assert_eq!(
            emu.read_register_u64("dczid_el0").unwrap(),
            DEFAULT_DCZID_EL0
        );
        let block = 64usize;
        let span = 4 * block;
        let start = emu.heap_alloc(span as u64).expect("heap");
        let target = start + block as u64 + 3;
        assert_only_the_block_was_zeroed(&mut emu, start, span, block, target);
    }
}
