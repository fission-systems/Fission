//! The PC's device models, driven the way a guest driver does it: registers
//! through the bus, rings in guest RAM, interrupts taken from and acknowledged
//! at the interrupt controllers, and time passing through `tick_and_route`.
//! Expected values come from the device specifications.

use fission_emulator::system::devices::LAPIC_DEFAULT_BASE;
use fission_emulator::system::machine::PcMachine;

mod hostile;
mod interrupts;
mod runner;
mod storage;
mod virtio;
mod xhci;

const RAM: u64 = 0x40_0000;

fn machine() -> PcMachine {
    PcMachine::new(RAM).expect("machine")
}

/// Remap the 8259A pair to vectors 0x20..0x30 and unmask only `irqs`.
fn init_pic(m: &mut PcMachine, irqs: &[u8]) {
    // The cascade input stays open.
    let mask = irqs
        .iter()
        .fold(!(1u16 << 2), |mask, irq| mask & !(1 << irq));
    for (port, value) in [
        (0x20u16, 0x11u8),
        (0x21, 0x20),
        (0x21, 4),
        (0x21, 1),
        (0xA0, 0x11),
        (0xA1, 0x28),
        (0xA1, 2),
        (0xA1, 1),
        (0x21, mask as u8),
        (0xA1, (mask >> 8) as u8),
    ] {
        m.bus.write_pio(port, 1, u64::from(value));
    }
}

/// Take the next 8259A interrupt, run `handler`, then send the EOI.
fn take_irq(m: &mut PcMachine, handler: impl FnOnce(&mut PcMachine)) -> Option<u8> {
    let irq = m.poll_next_interrupt()?.checked_sub(0x20)?;
    handler(m);
    if irq >= 8 {
        m.bus.write_pio(0xA0, 1, 0x20);
    }
    m.bus.write_pio(0x20, 1, 0x20);
    Some(irq)
}

fn enable_lapic(m: &mut PcMachine) {
    m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0xF0, 0x1FF);
}

fn lapic_eoi(m: &mut PcMachine) {
    m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0xB0, 0);
}

/// Bytes that differ between sectors and within one.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7) ^ (i / 512) as u8)
        .collect()
}
