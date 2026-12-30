//! Timers through the 8259A pair and the I/O APIC, and the trigger modes.

use super::{enable_lapic, init_pic, lapic_eoi, machine, take_irq};
use fission_emulator::system::devices::{Hpet, IOAPIC_DEFAULT_BASE, LAPIC_DEFAULT_BASE, Pit8254};
use fission_emulator::system::machine::PcMachine;

const HPET: u64 = 0xFED0_0000;
const LEVEL: u32 = 1 << 15;

fn route_gsi(m: &mut PcMachine, gsi: u32, entry_low: u32) {
    for (reg, value) in [(0x11 + 2 * gsi, 0), (0x10 + 2 * gsi, entry_low)] {
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, reg);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, value);
    }
}

fn start_pit(m: &mut PcMachine, mode: u8, count: u16) {
    let pit = m.pit;
    m.bus
        .device_mut::<Pit8254>(pit)
        .expect("PIT")
        .set_cycles_per_tick(1);
    m.bus.write_pio(0x43, 1, u64::from(0x30 | (mode << 1)));
    let [low, high] = count.to_le_bytes();
    m.bus.write_pio(0x40, 1, u64::from(low));
    m.bus.write_pio(0x40, 1, u64::from(high));
}

/// An operating system calibrates one clock with another, so they have to run
/// at the rates of their specifications: 8254 1.193182 MHz, PM timer 3.579545
/// MHz, HPET the period in its capability register.
#[test]
fn the_clocks_of_the_machine_agree() {
    let mut m = machine();
    m.bus.write_phys_u64(HPET + 0x10, 1); // main counter on
    m.bus.write_pio(0x43, 1, 0x34); // channel 0, both bytes, mode 2
    m.bus.write_pio(0x40, 1, 0);
    m.bus.write_pio(0x40, 1, 0);
    let pm = |m: &mut PcMachine| m.bus.read_pio(0x608, 4);
    let pit = |m: &mut PcMachine| {
        m.bus.write_pio(0x43, 1, 0); // latch channel 0
        let low = m.bus.read_pio(0x40, 1);
        low | (m.bus.read_pio(0x40, 1) << 8)
    };
    m.tick_and_route(1_000_000);
    let (hpet_start, pm_start, pit_start) =
        (m.bus.read_phys_u64(HPET + 0xF0), pm(&mut m), pit(&mut m));
    // 50 ms in steps that no clock divides evenly.
    for _ in 0..50_000 {
        m.tick_and_route(997);
    }
    let period_fs = m.bus.read_phys_u64(HPET) >> 32;
    let hpet_ns = (m.bus.read_phys_u64(HPET + 0xF0) - hpet_start) * period_fs / 1_000_000;
    let pm_ns = (pm(&mut m) - pm_start) * 1_000_000_000 / 3_579_545;
    let pit_ns = (pit_start - pit(&mut m)) * 1_000_000_000 / 1_193_182;
    for (clock, ns) in [("PM timer", pm_ns), ("PIT", pit_ns)] {
        assert!(
            ns.abs_diff(hpet_ns) < hpet_ns / 1000,
            "{clock}: {ns} ns, HPET: {hpet_ns} ns"
        );
    }
}

#[test]
fn pit_interrupts_once_per_period_through_the_pic() {
    let mut m = machine();
    init_pic(&mut m, &[0]);
    start_pit(&mut m, 2, 1000);
    let mut interrupts = 0;
    for _ in 0..10_000 {
        m.tick_and_route(1);
        while let Some(irq) = take_irq(&mut m, |_| {}) {
            assert_eq!(irq, 0);
            interrupts += 1;
        }
    }
    assert_eq!(interrupts, 10);
}

#[test]
fn pit_interrupts_once_per_period_through_gsi2() {
    let mut m = machine();
    enable_lapic(&mut m);
    route_gsi(&mut m, 2, 0x30);
    // The MADT moves IRQ0 to GSI2, so nothing arrives at GSI0.
    route_gsi(&mut m, 0, 0x31);
    start_pit(&mut m, 2, 1000);
    let mut interrupts = 0;
    for _ in 0..10_000 {
        m.tick_and_route(1);
        while let Some(vector) = m.poll_next_interrupt() {
            assert_eq!(vector, 0x30);
            lapic_eoi(&mut m);
            interrupts += 1;
        }
    }
    assert_eq!(interrupts, 10);
}

#[test]
fn a_pit_period_shorter_than_a_tick_still_interrupts() {
    let mut m = machine();
    init_pic(&mut m, &[0]);
    start_pit(&mut m, 2, 10);
    for _ in 0..5 {
        m.tick_and_route(1000);
        assert_eq!(take_irq(&mut m, |_| {}), Some(0));
        assert_eq!(take_irq(&mut m, |_| {}), None);
    }
}

#[test]
fn level_triggered_gsi_waits_for_the_eoi() {
    let mut m = machine();
    enable_lapic(&mut m);
    route_gsi(&mut m, 11, 0x41 | LEVEL);
    m.bus.set_irq_line(11, true);
    for _ in 0..3 {
        m.tick_and_route(1);
    }
    assert_eq!(m.poll_next_interrupt(), Some(0x41));
    m.tick_and_route(1);
    // In service, and Remote IRR holds the still-high line back.
    lapic_eoi(&mut m);
    assert_eq!(m.poll_next_interrupt(), None);
    // The EOI re-arms the entry, and the line is still high.
    m.tick_and_route(1);
    assert_eq!(m.poll_next_interrupt(), Some(0x41));
    m.bus.set_irq_line(11, false);
    lapic_eoi(&mut m);
    m.tick_and_route(1);
    assert_eq!(m.poll_next_interrupt(), None);
}

#[test]
fn pic_input_mode_follows_the_elcr() {
    let mut m = machine();
    init_pic(&mut m, &[5, 11]);
    m.bus.write_pio(0x4D1, 1, 1 << 3);
    for irq in [5, 11] {
        m.bus.set_irq_line(irq, true);
        m.tick_and_route(1);
        assert_eq!(take_irq(&mut m, |_| {}), Some(irq));
        m.tick_and_route(1);
        // An edge input does not repeat; a level input does until it falls.
        let again = take_irq(&mut m, |m| m.bus.set_irq_line(11, false));
        assert_eq!(again, (irq == 11).then_some(11));
        m.tick_and_route(1);
        assert_eq!(take_irq(&mut m, |_| {}), None);
    }
}

#[test]
fn hpet_timers_work_as_an_operating_system_programs_them() {
    const LEVEL_TIMER: u64 = 1 << 1;
    const ENABLE: u64 = 1 << 2;
    const PERIODIC: u64 = 1 << 3;
    const VAL_SET: u64 = 1 << 6;
    const MODE_32: u64 = 1 << 8;
    let mut m = machine();
    enable_lapic(&mut m);
    route_gsi(&mut m, 20, 0x50);
    route_gsi(&mut m, 21, 0x51 | LEVEL);
    let hpet = m.hpet;
    m.bus
        .device_mut::<Hpet>(hpet)
        .expect("HPET")
        .set_cycles_per_tick(1);
    // Timer 0: first at 500, then every 1000, edge-triggered on GSI20.
    let config = ENABLE | PERIODIC | VAL_SET | (20 << 9);
    m.bus.write_phys_u64(HPET + 0x100, config);
    m.bus.write_phys_u64(HPET + 0x108, 500);
    m.bus.write_phys_u64(HPET + 0x108, 1000);
    // Timer 1: one shot at 2250, level-triggered on GSI21, as a 32-bit driver.
    let config = ENABLE | LEVEL_TIMER | MODE_32 | (21 << 9);
    m.bus.write_phys_u64(HPET + 0x120, config);
    m.bus.write_phys_u32(HPET + 0x128, 2250);
    m.bus.write_phys_u64(HPET + 0x10, 1);

    let mut seen = Vec::new();
    for tick in 1..=5000u32 {
        m.tick_and_route(1);
        while let Some(vector) = m.poll_next_interrupt() {
            if vector == 0x51 {
                assert_eq!(m.bus.read_phys_u32(HPET + 0x20), 1 << 1);
                m.bus.write_phys_u32(HPET + 0x20, 1 << 1);
            }
            lapic_eoi(&mut m);
            seen.push((tick, vector));
        }
    }
    let expected = [
        (500, 0x50),
        (1500, 0x50),
        (2250, 0x51),
        (2500, 0x50),
        (3500, 0x50),
        (4500, 0x50),
    ];
    assert_eq!(seen, expected);

    // A tick longer than many periods must not stop the timer.
    m.tick_and_route(10_000);
    assert_eq!(m.poll_next_interrupt(), Some(0x50));
    lapic_eoi(&mut m);
    m.tick_and_route(499);
    assert_eq!(m.poll_next_interrupt(), None);
    m.tick_and_route(1);
    assert_eq!(m.poll_next_interrupt(), Some(0x50));
}

/// The clock event of an operating system that finds an HPET: timer 0 in the
/// place of the PIT, on IRQ0 and on the I/O APIC input the MADT says that is.
#[test]
fn an_hpet_with_legacy_replacement_takes_irq0_over_from_the_pit() {
    const ENABLE: u64 = 1 << 2;
    const PERIODIC: u64 = 1 << 3;
    const VAL_SET: u64 = 1 << 6;
    for apic in [false, true] {
        let mut m = machine();
        if apic {
            enable_lapic(&mut m);
            route_gsi(&mut m, 2, 0x30);
        } else {
            init_pic(&mut m, &[0]);
        }
        let count = |m: &mut PcMachine, ticks: u32| {
            let mut interrupts = 0;
            for _ in 0..ticks {
                m.tick_and_route(1);
                if apic {
                    while m.poll_next_interrupt().is_some() {
                        lapic_eoi(m);
                        interrupts += 1;
                    }
                } else {
                    while take_irq(m, |_| {}).is_some() {
                        interrupts += 1;
                    }
                }
            }
            interrupts
        };
        start_pit(&mut m, 2, 100);
        assert_eq!(count(&mut m, 1000), 10, "apic {apic}");

        let hpet = m.hpet;
        m.bus
            .device_mut::<Hpet>(hpet)
            .expect("HPET")
            .set_cycles_per_tick(1);
        let config = ENABLE | PERIODIC | VAL_SET;
        m.bus.write_phys_u64(HPET + 0x100, config);
        m.bus.write_phys_u64(HPET + 0x108, 500);
        m.bus.write_phys_u64(HPET + 0x10, 3);
        assert_eq!(count(&mut m, 5000), 10, "apic {apic}");

        // And back.
        m.bus.write_phys_u64(HPET + 0x10, 0);
        count(&mut m, 100);
        assert_eq!(count(&mut m, 1000), 10, "apic {apic}");
    }
}

#[test]
fn a_keyboard_command_acknowledgement_raises_irq1() {
    let mut m = machine();
    init_pic(&mut m, &[1]);
    m.bus.write_pio(0x60, 1, 0xF4);
    m.tick_and_route(1);
    let mut ack = 0;
    assert_eq!(take_irq(&mut m, |m| ack = m.bus.read_pio(0x60, 1)), Some(1));
    assert_eq!(ack, 0xFA);
    m.tick_and_route(1);
    assert_eq!(take_irq(&mut m, |_| {}), None);
}

#[test]
fn a_logical_broadcast_of_the_ioapic_reaches_a_cluster() {
    let mut m = machine();
    enable_lapic(&mut m);
    let mut arrives = |ldr: u32, destination: u32| {
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0xD0, ldr << 24);
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0xE0, 0x0FFF_FFFF); // cluster model
        route_gsi(&mut m, 10, 1 << 11 | 0x51); // logical destination, edge
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, 0x25);
        m.bus
            .write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, destination << 24);
        m.bus.set_irq_line(10, true);
        m.bus.set_irq_line(10, false);
        m.tick_and_route(1);
        let vector = m.poll_next_interrupt();
        if vector.is_some() {
            lapic_eoi(&mut m);
        }
        vector
    };
    assert_eq!(arrives(0x21, 0x21), Some(0x51));
    assert_eq!(arrives(0x21, 0x31), None);
    assert_eq!(arrives(0x21, 0x22), None);
    assert_eq!(arrives(0x21, 0xFF), Some(0x51));
}

/// A message is for the Local APIC that its destination names, or for all of
/// them, and this machine has only the one with ID 0.
#[test]
fn a_message_for_another_processor_does_not_arrive_here() {
    let mut m = machine();
    enable_lapic(&mut m);
    for (destination, arrives) in [(0, true), (1, false), (0xFF, true)] {
        route_gsi(&mut m, 2, 0x42);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, 0x15);
        m.bus
            .write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, destination << 24);
        m.bus.set_irq_line(0, true);
        m.bus.set_irq_line(0, false);
        m.tick_and_route(1);
        let from_ioapic = m.poll_next_interrupt();
        assert_eq!(from_ioapic, arrives.then_some(0x42), "to {destination:#x}");
        if arrives {
            lapic_eoi(&mut m);
        }

        let address = 0xFEE0_0000 | u64::from(destination) << 12;
        assert_eq!(m.deliver_msi(address, 0x56), arrives, "to {destination:#x}");
        let from_msi = m.poll_next_interrupt();
        assert_eq!(from_msi, arrives.then_some(0x56), "to {destination:#x}");
        if arrives {
            lapic_eoi(&mut m);
        }
    }
}
