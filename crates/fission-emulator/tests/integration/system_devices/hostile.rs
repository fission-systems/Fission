//! A guest that writes whatever it likes, everywhere, in a fixed pseudo-random
//! order. The test profile checks overflow and bounds, so a device that trusts
//! a guest value panics here, and one that loops on it never returns.

use super::machine;
use fission_emulator::system::devices::{
    AHCI_DEFAULT_BASE, FwCfgDevice, IOAPIC_DEFAULT_BASE, LAPIC_DEFAULT_BASE, MemoryDisk,
    NVME_DEFAULT_BASE, PCIE_ECAM_BASE, XHCI_DEFAULT_BASE,
};
use fission_emulator::system::machine::PcMachine;

const BLK: u64 = 0xFEB2_0000;
const NET: u64 = 0xFEB3_0000;
/// Rings and buffers share these 64 KiB, so they overwrite each other.
const RINGS: u64 = 0x10_0000;
const DMA_LINES: u64 = 1 << 5 | 1 << 10 | 1 << 11 | 1 << 12 | 1 << 15;

/// xorshift64*
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, limit: u64) -> u64 {
        (self.next() >> 8) % limit
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    /// Guest memory aligned to `align`.
    fn ring(&mut self, align: u64) -> u64 {
        RINGS + (self.below(0x1_0000) & !(align - 1))
    }

    /// Values that sit near the edges of what a device expects.
    fn value(&mut self) -> u64 {
        match self.below(8) {
            0 => self.next(),
            1 => u64::MAX - self.below(0x100),
            2 => 1 << self.below(64),
            3 | 4 => self.ring(16),
            _ => self.below(0x20),
        }
    }
}

fn write32(m: &mut PcMachine, base: u64, regs: &[(u64, u32)]) {
    for &(reg, value) in regs {
        m.bus.write_phys_u32(base + reg, value);
    }
}

/// Bring one DMA device up with legal registers over random memory, and ask it
/// to work.
fn start_dma(m: &mut PcMachine, rng: &mut Rng) {
    match rng.below(5) {
        0 => {
            let size = rng.pick(&[1, 7, 63]);
            write32(
                m,
                NVME_DEFAULT_BASE,
                &[(0x14, 0), (0x24, size << 16 | size)],
            );
            for reg in [0x28, 0x30] {
                let ring = rng.ring(0x1000);
                m.bus.write_phys_u64(NVME_DEFAULT_BASE + reg, ring);
            }
            let tail = rng.below(u64::from(size) + 1) as u32;
            write32(
                m,
                NVME_DEFAULT_BASE,
                &[(0x14, 0x0046_0001), (0x10, 1), (0x1000, tail)],
            );
        }
        1 => {
            for (reg, align) in [(0x100, 0x400), (0x108, 0x100)] {
                let ring = rng.ring(align);
                m.bus.write_phys_u64(AHCI_DEFAULT_BASE + reg, ring);
            }
            let slots = rng.next() as u32;
            write32(
                m,
                AHCI_DEFAULT_BASE,
                &[
                    (0x118, 0),
                    (0x004, 2),
                    (0x114, u32::MAX),
                    (0x118, 0x11),
                    (0x138, slots),
                ],
            );
        }
        2 => {
            for reg in [0x38, 0x2030, 0x2038] {
                let ring = rng.ring(64);
                m.bus.write_phys_u64(XHCI_DEFAULT_BASE + reg, ring | 1);
            }
            write32(
                m,
                XHCI_DEFAULT_BASE,
                &[(0x2028, 1), (0x2020, 2), (0x20, 5), (0x1000, 0)],
            );
        }
        _ => {
            let base = rng.pick(&[BLK, NET]);
            write32(
                m,
                base,
                &[(0x70, 0), (0x70, 3), (0x24, 1), (0x20, 1), (0x70, 0xB)],
            );
            for queue in 0..2 {
                write32(m, base, &[(0x30, queue), (0x38, 1 << rng.below(8))]);
                for reg in [0x80, 0x90, 0xA0] {
                    m.bus.write_phys_u64(base + reg, rng.ring(16));
                }
                write32(m, base, &[(0x44, 1)]);
            }
            write32(m, base, &[(0x70, 0xF), (0x50, 0), (0x50, 1)]);
        }
    }
}

/// One arbitrary access or a passage of time. Returns the lines asserted.
fn step(m: &mut PcMachine, rng: &mut Rng) -> u64 {
    let size = rng.pick(&[1u8, 2, 4, 4, 4, 8]);
    match rng.below(16) {
        0 => start_dma(m, rng),
        1..=3 => {
            let base = rng.pick(&[
                AHCI_DEFAULT_BASE,
                NVME_DEFAULT_BASE,
                XHCI_DEFAULT_BASE,
                BLK,
                NET,
                LAPIC_DEFAULT_BASE,
                IOAPIC_DEFAULT_BASE,
                0xFED0_0000,
                PCIE_ECAM_BASE,
            ]);
            let offset = match rng.below(4) {
                0 => rng.below(0x4000),
                1 => 0x1000 + rng.below(8) * 4,
                2 => 0x2020 + rng.below(8) * 4,
                _ => rng.below(0x60) * 4,
            };
            if rng.below(4) == 0 {
                m.bus.read_phys(base + offset, size);
            } else {
                m.bus.write_phys(base + offset, size, rng.value());
            }
        }
        4 | 5 => {
            let port = rng.pick(&[
                0x20, 0x21, 0x40, 0x43, 0x4D0, 0x60, 0x61, 0x64, 0x70, 0x71, 0xA0, 0xA1, 0x1F0,
                0x1F2, 0x1F3, 0x1F6, 0x1F7, 0x3D4, 0x3F6, 0x3F8, 0x3F9, 0x3FC, 0x510, 0x511, 0x604,
                0x608, 0xCF8, 0xCF9, 0xCFC,
            ]) + rng.below(2) as u16;
            if rng.below(3) == 0 {
                m.bus.read_pio(port, size.min(4));
            } else {
                m.bus.write_pio(port, size.min(4), rng.value());
            }
        }
        6..=12 => {
            // A few consecutive fields of some structure.
            let at = rng.ring(8);
            for field in 0..rng.below(8) {
                m.bus.write_phys_u64(at + field * 8, rng.value());
            }
        }
        _ => {
            m.tick_and_route(rng.pick(&[0, 1, 37, 1000, 1 << 20, u64::MAX]));
            // A few at most: a level input with automatic EOI never stops.
            for _ in 0..4 {
                m.poll_next_interrupt();
            }
        }
    }
    m.bus.irq_lines()
}

#[test]
fn random_guest_accesses_do_not_panic_or_hang_a_device() {
    let mut asserted = 0;
    for seed in 1..=8u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut m = machine();
        let disk = || Box::new(MemoryDisk::new(64));
        m.attach_ahci(disk(), 10).expect("attach");
        m.attach_nvme(disk(), 11).expect("attach");
        m.attach_virtio_blk(BLK, disk(), 12).expect("attach");
        m.attach_virtio_net(NET, [2; 6], 15).expect("attach");
        m.attach_xhci(5).expect("attach");
        m.attach_fw_cfg(FwCfgDevice::new(super::RAM, 1))
            .expect("attach");
        for _ in 0..20_000 {
            asserted |= step(&mut m, &mut rng);
        }

        // Whatever it did, a machine reset brings every device back.
        m.bus.reset_devices();
        m.tick_and_route(1);
        assert_eq!(m.bus.irq_lines() & DMA_LINES, 0, "seed {seed}");
        for (register, value) in [
            (AHCI_DEFAULT_BASE + 0x138, 0),
            (NVME_DEFAULT_BASE + 0x1C, 0),
            (BLK + 0x70, 0),
            (NET + 0x70, 0),
            (XHCI_DEFAULT_BASE + 0x24, 1),
        ] {
            assert_eq!(m.bus.read_phys_u32(register), value, "seed {seed}");
        }
    }
    // The sequences reach every bus master far enough to interrupt.
    assert_eq!(asserted & DMA_LINES, DMA_LINES);
}
