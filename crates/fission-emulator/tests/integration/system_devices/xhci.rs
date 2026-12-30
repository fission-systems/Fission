//! xHCI command and event rings.

use super::{init_pic, machine, take_irq};
use fission_emulator::system::devices::XHCI_DEFAULT_BASE;
use fission_emulator::system::machine::PcMachine;

const XHCI: u64 = XHCI_DEFAULT_BASE;
const USBCMD: u64 = XHCI + 0x20;
const USBSTS: u64 = XHCI + 0x24;
const IMAN: u64 = XHCI + 0x2020;
const ERDP: u64 = XHCI + 0x2038;
const COMMANDS: u64 = 0x10_0000;
const EVENTS: u64 = 0x10_1000;
const SEGMENTS: u64 = 0x10_2000;
const EVENT_TRBS: u64 = 16;

const NOOP: u32 = 23;
const ENABLE_SLOT: u32 = 9;
const DISABLE_SLOT: u32 = 10;
const ADDRESS_DEVICE: u32 = 11;
const CONFIGURE_ENDPOINT: u32 = 12;

fn start(m: &mut PcMachine) {
    m.bus.write_phys_u32(USBCMD, 1 << 1);
    m.bus.write_phys_u64(SEGMENTS, EVENTS);
    m.bus.write_phys_u32(SEGMENTS + 8, EVENT_TRBS as u32);
    for (reg, value) in [
        (0x38, COMMANDS | 1),
        (0x2028, 1),
        (0x2030, SEGMENTS),
        (0x2038, EVENTS),
        (0x2020, 0b10),
    ] {
        m.bus.write_phys_u64(XHCI + reg, value);
    }
    m.bus.write_phys_u32(XHCI + 0x58, 2); // CONFIG.MaxSlotsEn
    m.bus.write_phys_u32(USBCMD, 1 | 1 << 2);
    assert_eq!(m.bus.read_phys_u32(USBSTS) & 1, 0, "running");
}

fn controller() -> PcMachine {
    let mut m = machine();
    m.attach_xhci(5).expect("attach");
    init_pic(&mut m, &[5]);
    start(&mut m);
    m
}

fn command(m: &mut PcMachine, index: u64, kind: u32, slot: u32) {
    let at = COMMANDS + index * 16;
    m.bus.write_phys_u32(at + 12, slot << 24 | kind << 10 | 1);
}

fn ring(m: &mut PcMachine) {
    m.bus.write_phys_u32(XHCI + 0x1000, 0);
    m.tick_and_route(1);
}

/// Acknowledge the interrupt as a driver does.
fn irq(m: &mut PcMachine) -> Option<u8> {
    let irq = take_irq(m, |m| {
        m.bus.write_phys_u32(USBSTS, 1 << 3);
        m.bus.write_phys_u32(IMAN, 0b11);
    });
    m.tick_and_route(1);
    irq
}

/// Command index, slot and completion code of event `index`.
fn event(m: &mut PcMachine, index: u64) -> (u64, u32, u32) {
    let at = EVENTS + index * 16;
    let control = m.bus.read_phys_u32(at + 12);
    assert_eq!(control & 0xFC01, 33 << 10 | 1, "completion event {index}");
    let command = (m.bus.read_phys_u64(at) - COMMANDS) / 16;
    (command, control >> 24, m.bus.read_phys_u32(at + 8) >> 24)
}

#[test]
fn xhci_commands_complete_and_an_acknowledged_interrupt_goes_away() {
    let mut m = controller();
    let commands = [
        (NOOP, 0, 0, 1),
        (ENABLE_SLOT, 0, 1, 1),
        (ENABLE_SLOT, 0, 2, 1),
        // CONFIG allows two slots.
        (ENABLE_SLOT, 0, 0, 9),
        // The ports are empty, so nothing answers.
        (ADDRESS_DEVICE, 1, 1, 4),
        (DISABLE_SLOT, 2, 2, 1),
        (DISABLE_SLOT, 2, 2, 11),
        (ADDRESS_DEVICE, 200, 200, 11),
        (CONFIGURE_ENDPOINT, 1, 1, 5),
    ];
    for (index, (kind, slot, _, _)) in (0u64..).zip(commands) {
        command(&mut m, index, kind, slot);
    }
    ring(&mut m);
    for (index, (_, _, slot, code)) in (0u64..).zip(commands) {
        assert_eq!(event(&mut m, index), (index, slot, code));
    }
    assert_eq!(irq(&mut m), Some(5));
    assert!(!m.bus.is_irq_asserted(5));
    assert_eq!(irq(&mut m), None);
    for port in 0..4 {
        let portsc = m.bus.read_phys_u32(XHCI + 0x420 + port * 16);
        assert_eq!(portsc & 0b11, 0, "nothing connected");
    }

    // A controller reset drops a pending interrupt.
    command(&mut m, 9, NOOP, 0);
    ring(&mut m);
    assert!(m.bus.is_irq_asserted(5));
    m.bus.write_phys_u32(USBCMD, 1 << 1);
    assert!(!m.bus.is_irq_asserted(5));
}

#[test]
fn xhci_waits_for_room_in_the_event_ring() {
    let mut m = controller();
    for index in 0..20 {
        command(&mut m, index, NOOP, 0);
    }
    ring(&mut m);
    // One entry stays free to tell a full ring from an empty one.
    for index in 0..EVENT_TRBS - 1 {
        assert_eq!(event(&mut m, index).0, index);
    }
    assert_eq!(m.bus.read_phys_u32(EVENTS + 15 * 16 + 12), 0);
    m.bus.write_phys_u64(ERDP, EVENTS + 8 * 16);
    m.tick_and_route(1);
    assert_eq!(event(&mut m, 15).0, 15);
    // The ring wrapped, so the cycle bit is now 0.
    for index in 0..4u64 {
        let at = EVENTS + index * 16;
        assert_eq!(
            m.bus.read_phys_u64(at),
            COMMANDS + (16 + index) * 16,
            "event {index}"
        );
        assert_eq!(m.bus.read_phys_u32(at + 12) & 1, 0);
    }
}

#[test]
fn xhci_bad_ring_addresses_stop_the_controller() {
    for (reg, value) in [
        (0x38, u64::MAX),
        (0x2030, u64::MAX),
        (0x38, 0xF000_0001),
        (0x2028, 2),
    ] {
        let mut m = controller();
        command(&mut m, 0, NOOP, 0);
        m.bus.write_phys_u64(XHCI + reg, value);
        ring(&mut m);
        assert_eq!(
            m.bus.read_phys_u32(USBSTS) & 0b101,
            0b101,
            "halted by register {reg:#x}"
        );
        // Only a reset brings it back.
        m.bus.write_phys_u32(USBCMD, 1);
        assert_eq!(m.bus.read_phys_u32(USBSTS) & 0b101, 0b101);
        start(&mut m);
        ring(&mut m);
        assert_eq!(event(&mut m, 0), (0, 0, 1));
    }
    // An event ring segment, and a link target, at the end of the address space.
    for (addr, link) in [(SEGMENTS, false), (COMMANDS, true)] {
        let mut m = controller();
        m.bus.write_phys_u64(addr, u64::MAX);
        command(&mut m, 0, if link { 6 } else { NOOP }, 0);
        ring(&mut m);
        assert_eq!(m.bus.read_phys_u32(USBSTS) & 0b101, 0b101);
    }
}

#[test]
fn an_endless_command_ring_does_a_bounded_amount_of_work() {
    let mut m = controller();
    // A link TRB to itself, without a cycle toggle.
    m.bus.write_phys_u64(COMMANDS, COMMANDS);
    command(&mut m, 0, 6, 0);
    ring(&mut m);
    m.tick_and_route(1);
    assert_eq!(m.bus.read_phys_u32(USBSTS) & 0b101, 0);
    // The guest repairs the ring and the controller goes on.
    command(&mut m, 0, NOOP, 0);
    m.tick_and_route(1);
    assert_eq!(event(&mut m, 0), (0, 0, 1));
}
