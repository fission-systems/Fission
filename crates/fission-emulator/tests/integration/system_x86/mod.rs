//! Small x86-64 guests under `system::SystemRunner`, each held to what the
//! Intel SDM says the processor does.
//!
//! A guest starts in ring 0 at [`KERNEL`] with the low 2 MiB mapped one to one
//! for the supervisor. Every vector has a gate to a handler that halts, so
//! where a guest stopped says which exception it took; a test that wants more
//! installs its own handler.

mod exceptions;
mod features;
mod flat32;
mod instructions;
mod machine;
mod paging;
mod privilege;
mod refusals;

use std::sync::{Arc, Mutex, MutexGuard};

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::pcode::state::MachineState;
use fission_emulator::system::x86::{
    DescriptorTableReg, SegmentCache, SegmentDescriptor, X86SystemState,
};
use fission_emulator::system::{
    PcMachine, SystemBusRamAdapter, SystemEnv, SystemRunStats, SystemRunner, UnsupportedGuest,
};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const PML4: u64 = 0x1000;
const PDPT: u64 = 0x2000;
const PD: u64 = 0x3000;
/// Maps [`DATA`]: 512 supervisor pages, none present at first.
const DATA_PT: u64 = 0x4000;
const IDT: u64 = 0x5000;
/// Maps [`USER`]: 512 user pages.
const USER_PT: u64 = 0x6000;
const TSS: u64 = 0x7000;
const GDT: u64 = 0x8000;

const KERNEL: u64 = 0x10_0000;
/// The handler of vector `n` is at `HANDLERS + n * HANDLER_SIZE`.
const HANDLERS: u64 = 0x11_0000;
const HANDLER_SIZE: u64 = 0x100;
const KERNEL_STACK: u64 = 0x18_0000;
/// `RSP0` in the TSS.
const RING0_STACK: u64 = 0x17_0000;
/// `IST1` in the TSS.
const IST1_STACK: u64 = 0x16_0000;
/// Kernel data that is not mapped until a test or a handler maps it, and the
/// physical memory meant for it.
const DATA: u64 = 0x20_0000;
const DATA_FRAMES: u64 = 0x30_0000;
/// Ring 3 code, one page mapped by [`Guest::enter_user`], and its stack.
const USER: u64 = 0x40_0000;
const USER_FRAMES: u64 = 0x50_0000;
const USER_STACK: u64 = USER + 0x1800;

const PRESENT: u64 = 1;
const WRITABLE: u64 = 2;
const USER_PAGE: u64 = 4;
const LARGE: u64 = 0x80;
const NO_EXECUTE: u64 = 1 << 63;

const KERNEL_CS: u16 = 0x10;
const KERNEL_DS: u16 = 0x18;
const COMPAT_CS: u16 = 0x23;
const USER_DS: u16 = 0x2B;
const USER_CS: u16 = 0x33;
const TSS_SELECTOR: u16 = 0x40;

const DESCRIPTORS: [u64; 8] = [
    0,
    0,
    0x00AF_9A00_0000_FFFF, // 0x10: 64-bit code, ring 0
    0x00CF_9200_0000_FFFF, // 0x18: data, ring 0
    0x00CF_FA00_0000_FFFF, // 0x20: 32-bit code, ring 3
    0x00CF_F200_0000_FFFF, // 0x28: data, ring 3
    0x00AF_FA00_0000_FFFF, // 0x30: 64-bit code, ring 3
    0x00CF_1200_0000_FFFF, // 0x38: data, ring 0, not present
];

const DE: u8 = 0;
const DB: u8 = 1;
const BP: u8 = 3;
const UD: u8 = 6;
const DF: u8 = 8;
const NP: u8 = 11;
const SS: u8 = 12;
const GP: u8 = 13;
const PF: u8 = 14;

/// Maps the page of `DATA` that faulted to the same page of `DATA_FRAMES`,
/// writable and for every ring, and returns. Counts its calls at 0x178000.
#[rustfmt::skip]
const DEMAND_PAGING: &[u8] = &[
    0x50,                                          // push rax
    0x51,                                          // push rcx
    0xFF, 0x04, 0x25, 0x00, 0x80, 0x17, 0x00,      // inc dword ptr [0x178000]
    0x0F, 0x20, 0xD0,                              // mov rax, cr2
    0x48, 0xC1, 0xE8, 0x0C,                        // shr rax, 12
    0x25, 0xFF, 0x01, 0x00, 0x00,                  // and eax, 0x1FF
    0x48, 0x8D, 0x0C, 0xC5, 0x00, 0x40, 0x00, 0x00, // lea rcx, [rax*8 + 0x4000]
    0xC1, 0xE0, 0x0C,                              // shl eax, 12
    0x0D, 0x07, 0x00, 0x30, 0x00,                  // or eax, 0x300007
    0x48, 0x89, 0x01,                              // mov [rcx], rax
    0x0F, 0x01, 0x39,                              // invlpg [rcx]
    0x59,                                          // pop rcx
    0x58,                                          // pop rax
    0x48, 0x83, 0xC4, 0x08,                        // add rsp, 8
    0x48, 0xCF,                                    // iretq
];

/// What the processor pushed for a handler, read back from its stack.
#[derive(Debug, PartialEq, Eq)]
struct Frame {
    error_code: Option<u64>,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

struct Guest {
    emu: Emulator,
    machine: Arc<Mutex<PcMachine>>,
}

impl Guest {
    fn new(kernel: &[u8]) -> Self {
        let mut m = PcMachine::new(16 * 1024 * 1024).unwrap();
        let table = PRESENT | WRITABLE | USER_PAGE;
        m.bus.write_phys_u64(PML4, PDPT | table);
        m.bus.write_phys_u64(PDPT, PD | table);
        // The device window below 4 GiB, as one 1 GiB page.
        m.bus
            .write_phys_u64(PDPT + 24, 0xC000_0000 | LARGE | WRITABLE | PRESENT);
        m.bus.write_phys_u64(PD, LARGE | WRITABLE | PRESENT);
        m.bus.write_phys_u64(PD + 8, DATA_PT | table);
        m.bus.write_phys_u64(PD + 16, USER_PT | table);

        for (index, raw) in DESCRIPTORS.into_iter().enumerate() {
            m.bus.write_phys_u64(GDT + index as u64 * 8, raw);
        }
        // A 64-bit TSS, marked busy because `TR` already holds it.
        m.bus
            .write_phys_u64(GDT + 0x40, 0x0000_8B00_0000_0067 | (TSS << 16));
        m.bus.write_phys_u64(GDT + 0x48, 0);
        m.bus.write_phys_u64(TSS + 4, RING0_STACK);
        m.bus.write_phys_u64(TSS + 0x24, IST1_STACK);
        // No I/O permission bitmap.
        m.bus.write_phys_bytes(TSS + 0x66, &[0x68, 0]).unwrap();

        m.cpu = X86SystemState::long_mode_flat(PML4);
        m.cpu.gdtr = DescriptorTableReg {
            base: GDT,
            limit: 0x4F,
        };
        m.cpu.idtr = DescriptorTableReg {
            base: IDT,
            limit: 0xFFF,
        };
        m.cpu.tr = SegmentDescriptor::parse_entry(0x0000_8B00_0000_0067 | (TSS << 16))
            .into_cache(TSS_SELECTOR);
        m.bus.load_phys_bytes(KERNEL, kernel).unwrap();

        let mut guest = Self::on(m, "x86:LE:64:default", KERNEL);
        for vector in 0..=255 {
            guest.handler(vector, &[0xF4] /* hlt */);
        }
        guest.set("RSP", KERNEL_STACK);
        guest.set("IF", 0);
        guest
    }

    /// 16-bit code at 0x7C00, with every segment at zero.
    fn boot_sector(code: &[u8]) -> Self {
        let mut m = PcMachine::new(16 * 1024 * 1024).unwrap();
        m.cpu = X86SystemState::reset_real_mode();
        m.cpu.cs = SegmentCache::real_mode_cs(0);
        m.bus.load_phys_bytes(0x7C00, code).unwrap();
        let mut guest = Self::on(m, "x86:LE:16:Real Mode", 0x7C00);
        guest.set("SP", 0x7000);
        guest.set("IF", 0);
        guest
    }

    /// `code` in memory of the emulator's own instead of on the bus, as the JIT
    /// needs it.
    fn in_page_map(code: &[u8]) -> Self {
        let mut guest = Self::new(&[]);
        guest.machine().cpu.cr0 &= !fission_emulator::system::x86::cr0::PG;
        let state = &mut guest.emu.state;
        state.system_ram = None;
        state
            .page_map
            .map_region(KERNEL, 0x10_0000, prot::RWX, true);
        let ram = state.ram_space();
        state.write_space(ram, KERNEL, code).unwrap();
        guest
    }

    /// An emulator over the machine, its memory being the bus.
    fn on(machine: PcMachine, language: &str, pc: u64) -> Self {
        let machine = Arc::new(Mutex::new(machine));
        // Only the language is taken from it.
        let binary = LoadedBinaryBuilder::new("guest".into(), DataBuffer::Heap(vec![0x90; 16]))
            .format("raw")
            .is_64bit(language.contains(":64:"))
            .image_base(pc)
            .entry_point(pc)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: pc,
                virtual_size: 16,
                file_offset: 0,
                file_size: 16,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec(language)
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = if language.contains(":16:") {
            fission_emulator::system::real_mode_arch()
        } else {
            ArchInfo::from_language_id(language, Some(&binary)).unwrap()
        };
        let mut state = MachineState::new();
        state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(&machine))));
        let env = SystemEnv::from_shared(Arc::clone(&machine));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.pc = pc;
        Self { emu, machine }
    }

    fn machine(&self) -> MutexGuard<'_, PcMachine> {
        self.machine.lock().unwrap()
    }

    /// Replace the handler of `vector`, behind an interrupt gate of ring 0.
    fn handler(&mut self, vector: u8, code: &[u8]) {
        assert!(code.len() as u64 <= HANDLER_SIZE);
        let at = HANDLERS + u64::from(vector) * HANDLER_SIZE;
        self.machine().bus.load_phys_bytes(at, code).unwrap();
        self.gate(vector, at, 0, 0);
    }

    fn gate(&mut self, vector: u8, target: u64, dpl: u64, ist: u64) {
        let at = IDT + u64::from(vector) * 16;
        let low = (target & 0xFFFF)
            | u64::from(KERNEL_CS) << 16
            | ist << 32
            | (0x8E | dpl << 5) << 40
            | (target & 0xFFFF_0000) << 32;
        let mut m = self.machine();
        m.bus.write_phys_u64(at, low);
        m.bus.write_phys_u64(at + 8, target >> 32);
    }

    /// Map page `index` of `DATA` to the same page of `DATA_FRAMES`.
    fn map_data(&mut self, index: u64, flags: u64) {
        let entry = (DATA_FRAMES + index * 0x1000) | flags;
        self.machine()
            .bus
            .write_phys_u64(DATA_PT + index * 8, entry);
    }

    /// Start in ring 3 with `code`, instead of in the kernel.
    fn enter_user(&mut self, code: &[u8]) {
        {
            let mut m = self.machine();
            for index in 0..2 {
                let entry = (USER_FRAMES + index * 0x1000) | PRESENT | WRITABLE | USER_PAGE;
                m.bus.write_phys_u64(USER_PT + index * 8, entry);
            }
            m.bus.load_phys_bytes(USER_FRAMES, code).unwrap();
            m.cpu.cs = SegmentCache::flat_64_code(USER_CS, 3);
            m.cpu.ss = SegmentCache::flat_64_data(USER_DS, 3);
        }
        self.emu.pc = USER;
        self.set("RSP", USER_STACK);
    }

    fn set(&mut self, register: &str, value: u64) {
        self.emu.write_register_u64(register, value).unwrap();
    }

    fn get(&mut self, register: &str) -> u64 {
        self.emu.read_register_u64(register).unwrap()
    }

    fn gprs(&mut self) -> [u64; 16] {
        [
            "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11",
            "R12", "R13", "R14", "R15",
        ]
        .map(|name| self.get(name))
    }

    fn try_run(&mut self, steps: u64) -> anyhow::Result<SystemRunStats> {
        SystemRunner::new(Arc::clone(&self.machine)).run(&mut self.emu, steps)
    }

    /// Run until the guest halts with interrupts off, powers off or shuts down.
    fn run(&mut self) -> SystemRunStats {
        let mut total = SystemRunStats::default();
        for _ in 0..200_000 {
            let stats = self
                .try_run(1)
                .unwrap_or_else(|error| panic!("at 0x{:X}: {error:#}", self.emu.pc));
            total.instructions += stats.instructions;
            total.interrupts_delivered += stats.interrupts_delivered;
            total.triple_faulted |= stats.triple_faulted;
            total.powered_off |= stats.powered_off;
            total.serial_output = stats.serial_output;
            let halted = self.machine().cpu.halted && self.get("IF") == 0;
            if halted || total.triple_faulted || total.powered_off {
                return total;
            }
        }
        panic!("the guest did not stop; now at 0x{:X}", self.emu.pc);
    }

    /// Run a guest that must stop on something the machine does not model.
    fn refusal(&mut self) -> UnsupportedGuest {
        for _ in 0..1000 {
            if let Err(error) = self.try_run(1) {
                return error
                    .downcast_ref::<UnsupportedGuest>()
                    .unwrap_or_else(|| panic!("another error: {error:#}"))
                    .clone();
            }
        }
        panic!("the guest was not refused; now at 0x{:X}", self.emu.pc);
    }

    /// The vector whose default handler the guest halted in.
    fn halted_in(&self) -> Option<u8> {
        let offset = self.emu.pc.checked_sub(HANDLERS + 1)?;
        (self.machine().cpu.halted && offset % HANDLER_SIZE == 0)
            .then(|| u8::try_from(offset / HANDLER_SIZE).ok())
            .flatten()
    }

    /// Run, and expect the exception `vector` with its frame.
    fn takes(&mut self, vector: u8) -> Frame {
        self.run();
        assert_eq!(self.halted_in(), Some(vector), "now at 0x{:X}", self.emu.pc);
        self.frame(matches!(vector, DF | 10..=14 | 17))
    }

    fn frame(&mut self, has_error_code: bool) -> Frame {
        let mut at = self.get("RSP");
        let mut m = self.machine();
        let mut pop = || {
            let value = m.bus.read_phys_u64(at);
            at += 8;
            value
        };
        Frame {
            error_code: has_error_code.then(&mut pop),
            rip: pop(),
            cs: pop(),
            rflags: pop(),
            rsp: pop(),
            ss: pop(),
        }
    }

    fn cr0_and_cr4(&self) -> (u64, u64) {
        let m = self.machine();
        (m.cpu.cr0, m.cpu.cr4)
    }

    fn phys_u64(&self, at: u64) -> u64 {
        self.machine().bus.read_phys_u64(at)
    }

    /// Assert an interrupt from a device, through the local APIC.
    fn raise(&mut self, vector: u8) {
        let mut m = self.machine();
        // Software-enable the APIC in its spurious-interrupt register.
        m.bus.write_phys_u32(0xFEE0_00F0, 0x1FF);
        assert!(m.deliver_msi(0xFEE0_0000, u32::from(vector)));
    }
}
