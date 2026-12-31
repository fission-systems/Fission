//! Dynamic x86 execution-mode frontend switcher (`Real 16 <-> Protected 32 <-> Long 64`).
//!
//! Caches compiled `RuntimeSleighFrontend` instances for each x86 width so
//! mode transitions flush `BlockCache` and swap decoding context without
//! recompiling `.sla` tables.

use std::sync::Arc;

use anyhow::Result;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use crate::arch::ArchInfo;
use crate::core::Emulator;
use crate::system::x86::X86Mode;

/// Which SLEIGH decode width corresponds to an [`X86Mode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeWidth {
    Bits16,
    Bits32,
    Bits64,
}

impl DecodeWidth {
    pub const fn from_mode(mode: X86Mode) -> Self {
        match mode {
            X86Mode::Real | X86Mode::Protected16 => Self::Bits16,
            X86Mode::Protected32 | X86Mode::Compatibility => Self::Bits32,
            X86Mode::Long64 => Self::Bits64,
        }
    }

    pub const fn language_id(self) -> &'static str {
        match self {
            Self::Bits16 => "x86:LE:16:Real Mode",
            Self::Bits32 => "x86:LE:32:default",
            Self::Bits64 => "x86:LE:64:default",
        }
    }

    pub const fn is_64bit(self) -> bool {
        matches!(self, Self::Bits64)
    }
}

/// Cached SLEIGH frontends for dynamic 16/32/64-bit x86 mode transitions.
pub struct ModeSwitcher {
    s16: Option<Arc<RuntimeSleighFrontend>>,
    s32: Option<Arc<RuntimeSleighFrontend>>,
    s64: Option<Arc<RuntimeSleighFrontend>>,
    active: DecodeWidth,
}

impl ModeSwitcher {
    pub fn new(initial: DecodeWidth) -> Self {
        Self {
            s16: None,
            s32: None,
            s64: None,
            active: initial,
        }
    }

    pub fn active_width(&self) -> DecodeWidth {
        self.active
    }

    fn load_frontend(width: DecodeWidth) -> Result<Arc<RuntimeSleighFrontend>> {
        let lang = width.language_id();
        let binary = LoadedBinaryBuilder::new("mode.bin".into(), DataBuffer::Heap(vec![0x90]))
            .format("raw")
            .is_64bit(width.is_64bit())
            .image_base(0x1000)
            .entry_point(0x1000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 1,
                file_offset: 0,
                file_size: 1,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec(lang)
            .build()?;
        let load_spec = binary
            .load_spec()
            .ok_or_else(|| anyhow::anyhow!("missing load spec for {lang}"))?
            .clone();
        let frontend = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("no SLEIGH frontend available for {lang}"))?;
        Ok(Arc::new(frontend))
    }

    fn get_or_load(&mut self, width: DecodeWidth) -> Result<Arc<RuntimeSleighFrontend>> {
        let slot = match width {
            DecodeWidth::Bits16 => &mut self.s16,
            DecodeWidth::Bits32 => &mut self.s32,
            DecodeWidth::Bits64 => &mut self.s64,
        };
        if let Some(existing) = slot {
            return Ok(Arc::clone(existing));
        }
        let loaded = Self::load_frontend(width)?;
        *slot = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// Ensure `emu` is decoding with the frontend matching `mode`.
    /// Returns `Ok(true)` if a mode transition occurred.
    pub fn ensure_mode(&mut self, emu: &mut Emulator, mode: X86Mode) -> Result<bool> {
        let target = DecodeWidth::from_mode(mode);
        if target == self.active {
            return Ok(false);
        }
        let frontend = self.get_or_load(target)?;
        let arch = ArchInfo::from_language_id(target.language_id(), None)?;
        emu.sleigh = frontend;
        emu.arch = arch;
        emu.state.page_map.set_64bit(target.is_64bit());
        emu.block_cache.flush_all();
        self.active = target;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::page_map::prot;
    use crate::pcode::state::MachineState;
    use crate::system::env::SystemEnv;
    use crate::system::machine::PcMachine;
    use crate::system::runner::SystemRunner;
    use crate::system::x86::{SegmentCache, X86SystemState, cr0, efer};
    use std::sync::Mutex;

    #[test]
    fn dynamic_switch_real16_to_prot32_to_long64_prints_rpl() {
        // Three mode-native instruction sequences printing 'R' (16-bit),
        // 'P' (32-bit), and 'L' (64-bit) to COM1 (0x3F8).
        #[rustfmt::skip]
        let code16: &[u8] = &[
            0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'R',             // mov al, 'R'
            0xEE,                   // out dx, al
            0xF4,                   // hlt
        ];
        #[rustfmt::skip]
        let code32: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'P',             // mov al, 'P'
            0xEE,                   // out dx, al
            0xF4,                   // hlt
        ];
        #[rustfmt::skip]
        let code64: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'L',             // mov al, 'L'
            0xEE,                   // out dx, al
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF,             // out dx, ax (S5 poweroff)
            0xF4,                   // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu = X86SystemState::reset_real_mode();
        machine.cpu.cs = SegmentCache::real_mode_cs(0);
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));

        let binary = LoadedBinaryBuilder::new("boot.bin".into(), DataBuffer::Heap(code16.to_vec()))
            .format("raw")
            .is_64bit(false)
            .image_base(0x7C00)
            .entry_point(0x7C00)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x7C00,
                virtual_size: code16.len() as u64,
                file_offset: 0,
                file_size: code16.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:16:Real Mode")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:16:Real Mode", Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(0x7000, 0x3000, prot::RWX, true);
        emu.state.write_space(ram, 0x7C00, code16).unwrap();
        emu.state.write_space(ram, 0x8000, code32).unwrap();
        emu.state.write_space(ram, 0x9000, code64).unwrap();

        let mut switcher = ModeSwitcher::new(DecodeWidth::Bits16);
        let runner = SystemRunner::new(Arc::clone(&shared));

        // 1. Real Mode 16-bit -> 'R'
        let _ = runner.run(&mut emu, 8).unwrap();
        assert_eq!(shared.lock().unwrap().serial_output(), b"R");

        // 2. Protected Mode 32-bit -> 'P'
        {
            let mut m = shared.lock().unwrap();
            m.cpu.halted = false;
            let next_cr0 = m.cpu.cr0 | cr0::PE;
            m.cpu.write_cr0(next_cr0);
            m.cpu.cs = SegmentCache {
                selector: 0x08,
                base: 0,
                limit: 0xFFFF_FFFF,
                access: 0xC09A,
            };
            assert!(switcher.ensure_mode(&mut emu, m.cpu.mode()).unwrap());
        }
        assert_eq!(switcher.active_width(), DecodeWidth::Bits32);
        emu.pc = 0x8000;
        let _ = runner.run(&mut emu, 8).unwrap();
        assert_eq!(shared.lock().unwrap().serial_output(), b"RP");

        // 3. Long Mode 64-bit -> 'L' + ACPI S5 poweroff
        {
            let mut m = shared.lock().unwrap();
            m.cpu.halted = false;
            m.cpu.write_efer(efer::LME | efer::NXE);
            let next_cr0 = m.cpu.cr0 | cr0::PG;
            m.cpu.write_cr0(next_cr0);
            m.cpu.cs = SegmentCache::flat_64_code(0x10, 0);
            assert!(switcher.ensure_mode(&mut emu, m.cpu.mode()).unwrap());
        }
        assert_eq!(switcher.active_width(), DecodeWidth::Bits64);
        emu.pc = 0x9000;
        let stats = runner.run(&mut emu, 16).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.serial_output, b"RPL");
    }
}
