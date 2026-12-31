//! Cleanroom xHCI 1.1 USB 3.0 host controller skeleton (MMIO + Command Ring).
//!
//! Reference: eXtensible Host Controller Interface for Universal Serial Bus
//! (xHCI) Revision 1.1 (Capability `0x00..=0x1F`, Operational `0x20..`,
//! Port Register Set starting at `OP + 0x400`, Doorbell Array at `0x1000`).

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent, SystemBus};

pub const XHCI_DEFAULT_BASE: u64 = 0xFEB4_0000;
pub const XHCI_MMIO_SIZE: u64 = 0x4000;

const OP_BASE: u64 = 0x20;
const OP_USBCMD: u64 = OP_BASE + 0x00;
const OP_USBSTS: u64 = OP_BASE + 0x04;
const OP_PAGESIZE: u64 = OP_BASE + 0x08;
const OP_CRCR_LO: u64 = OP_BASE + 0x18;
const OP_CRCR_HI: u64 = OP_BASE + 0x1C;
const OP_DCBAAP_LO: u64 = OP_BASE + 0x30;
const OP_DCBAAP_HI: u64 = OP_BASE + 0x34;
const OP_CONFIG: u64 = OP_BASE + 0x38;
const OP_PORTSC_BASE: u64 = OP_BASE + 0x400;

const DB_HOST: u64 = 0x1000;
const DB_SLOT1: u64 = 0x1004;

const USBCMD_RUN: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_EINT: u32 = 1 << 3;

const TRB_NORMAL: u32 = 1;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_NOOP_CMD: u32 = 23;
const TRB_TRANSFER_EVENT: u32 = 32;
const TRB_CMD_COMPLETION: u32 = 33;

const RTS_BASE: u64 = 0x2000;
const IR0_IMAN: u64 = RTS_BASE + 0x20;
const IR0_IMOD: u64 = RTS_BASE + 0x24;
const IR0_ERSTSZ: u64 = RTS_BASE + 0x28;
const IR0_ERSTBA_LO: u64 = RTS_BASE + 0x30;
const IR0_ERSTBA_HI: u64 = RTS_BASE + 0x34;
const IR0_ERDP_LO: u64 = RTS_BASE + 0x38;
const IR0_ERDP_HI: u64 = RTS_BASE + 0x3C;

const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;

const MAX_PORTS: usize = 4;
const MAX_SLOTS: usize = 16;

fn follow_link_trb(bus: &mut SystemBus, ptr: u64, control: u32, cycle: u32) -> Option<(u64, u32)> {
    let next = bus.read_phys_u64(ptr) & !0x0F;
    if next == 0 {
        return None;
    }
    let next_cycle = if (control & (1 << 1)) != 0 {
        cycle ^ 1
    } else {
        cycle
    };
    Some((next, next_cycle))
}

/// Cleanroom xHCI 1.1 controller supporting capability discovery, port reset,
/// Command Ring TRBs (`No-Op`, `Enable Slot`, `Disable Slot`, `Address Device`),
/// and Interrupter 0 Event Ring Segment Table completion delivery.
pub struct XhciController {
    irq_line: u8,
    usbcmd: u32,
    usbsts: u32,
    crcr: u64,
    dcbaap: u64,
    config: u32,
    ports: [u32; MAX_PORTS],
    slots_used: [bool; MAX_SLOTS],
    cmd_pending: bool,
    last_cmd_completion: Option<(u32 /* slot */, u32 /* cc */)>,
    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    ev_index: u32,
    ev_cycle: u32,
    hid_ring: u64,
    hid_cycle: u32,
    hid_pending: bool,
    hid_reports: VecDeque<[u8; 8]>,
    pending_irqs: Vec<IrqEvent>,
}

impl XhciController {
    pub fn new(irq_line: u8) -> Self {
        let mut ports = [0u32; MAX_PORTS];
        // Port 0: connected USB 3.0 device (CCS=1, PED=0, Speed=4 SuperSpeed, CSC=1).
        ports[0] = 1 | (4 << 10) | (1 << 17);
        Self {
            irq_line,
            usbcmd: 0,
            usbsts: USBSTS_HCH,
            crcr: 0,
            dcbaap: 0,
            config: 0,
            ports,
            slots_used: [false; MAX_SLOTS],
            cmd_pending: false,
            last_cmd_completion: None,
            iman: 0,
            imod: 0,
            erstsz: 0,
            erstba: 0,
            erdp: 0,
            ev_index: 0,
            ev_cycle: 1,
            hid_ring: 0,
            hid_cycle: 1,
            hid_pending: false,
            hid_reports: VecDeque::new(),
            pending_irqs: Vec::new(),
        }
    }

    /// Attach a Slot 1 interrupt-IN Transfer Ring carrying 8-byte USB HID Boot Keyboard reports.
    pub fn attach_hid_transfer_ring(&mut self, ring_gpa: u64, cycle: u32) {
        self.hid_ring = ring_gpa & !0x0F;
        self.hid_cycle = cycle & 1;
    }

    /// Queue an 8-byte USB HID Boot Keyboard report (`[mods, reserved, key0..key5]`).
    pub fn push_hid_key_report(&mut self, report: [u8; 8]) {
        self.hid_reports.push_back(report);
    }

    /// Deliver queued USB HID Boot Keyboard reports to pending `TRB_NORMAL` descriptors
    /// on Slot 1 EP1 and emit `TRB_TRANSFER_EVENT` completions on Interrupter 0.
    pub fn process_hid_transfers(&mut self, bus: &mut SystemBus) -> usize {
        if !self.hid_pending || (self.usbcmd & USBCMD_RUN) == 0 || self.hid_ring == 0 {
            return 0;
        }
        self.hid_pending = false;
        let mut ptr = self.hid_ring;
        let mut delivered = 0usize;
        let mut link_hops = 0u32;

        while let Some(report) = self.hid_reports.front().copied() {
            let control = bus.read_phys_u32(ptr + 12);
            if (control & 1) != self.hid_cycle {
                break;
            }
            let trb_type = (control >> 10) & 0x3F;
            if trb_type == TRB_LINK {
                let Some((next, next_cycle)) = (link_hops < 16)
                    .then(|| follow_link_trb(bus, ptr, control, self.hid_cycle))
                    .flatten()
                else {
                    break;
                };
                ptr = next;
                self.hid_cycle = next_cycle;
                link_hops += 1;
                continue;
            }
            if trb_type != TRB_NORMAL {
                break;
            }
            let buf_gpa = bus.read_phys_u64(ptr);
            let len = (bus.read_phys_u32(ptr + 8) & 0x1_FFFF).min(8) as usize;
            if buf_gpa == 0 || len == 0 {
                break;
            }
            if bus.write_phys_bytes(buf_gpa, &report[..len]).is_err() {
                break;
            }
            let _ = self.hid_reports.pop_front();
            let residue = (8usize.saturating_sub(len)) as u32;
            self.post_event(bus, TRB_TRANSFER_EVENT, ptr, 1, 1, residue);
            self.usbsts |= USBSTS_EINT;
            if self.erstsz == 0 || (self.iman & IMAN_IE) != 0 {
                self.pending_irqs.push(IrqEvent {
                    line: self.irq_line,
                    asserted: true,
                });
            }
            ptr = ptr.wrapping_add(16);
            delivered += 1;
        }
        self.hid_ring = ptr;
        delivered
    }

    pub fn last_completion(&self) -> Option<(u32, u32)> {
        self.last_cmd_completion
    }

    pub fn slot_enabled(&self, slot_id: usize) -> bool {
        slot_id >= 1 && slot_id <= MAX_SLOTS && self.slots_used[slot_id - 1]
    }

    fn reset_controller(&mut self) {
        self.usbcmd = 0;
        self.usbsts = USBSTS_HCH;
        self.crcr = 0;
        self.dcbaap = 0;
        self.config = 0;
        self.slots_used = [false; MAX_SLOTS];
        self.cmd_pending = false;
        self.last_cmd_completion = None;
        self.iman = 0;
        self.imod = 0;
        self.erstsz = 0;
        self.erstba = 0;
        self.erdp = 0;
        self.ev_index = 0;
        self.ev_cycle = 1;
        self.hid_ring = 0;
        self.hid_cycle = 1;
        self.hid_pending = false;
        self.hid_reports.clear();
    }

    fn post_event(
        &mut self,
        bus: &mut SystemBus,
        trb_type: u32,
        trb_ptr: u64,
        slot_id: u32,
        cc: u32,
        status_lo: u32,
    ) {
        if self.erstsz == 0 || self.erstba == 0 {
            return;
        }
        let ring_base = bus.read_phys_u64(self.erstba) & !0x3F;
        let ring_size = bus.read_phys_u32(self.erstba + 8) & 0xFFFF;
        if ring_base == 0 || ring_size == 0 {
            return;
        }
        let dst = ring_base + u64::from(self.ev_index) * 16;
        let mut trb = [0u8; 16];
        trb[0..8].copy_from_slice(&trb_ptr.to_le_bytes());
        trb[8..12].copy_from_slice(&((cc << 24) | (status_lo & 0x00FF_FFFF)).to_le_bytes());
        let ctrl = (trb_type << 10) | (slot_id << 24) | (self.ev_cycle & 1);
        trb[12..16].copy_from_slice(&ctrl.to_le_bytes());
        let _ = bus.write_phys_bytes(dst, &trb);

        self.ev_index += 1;
        if self.ev_index >= ring_size {
            self.ev_index = 0;
            self.ev_cycle ^= 1;
        }
        self.iman |= IMAN_IP;
    }

    fn post_cmd_event(&mut self, bus: &mut SystemBus, cmd_trb_ptr: u64, slot_id: u32, cc: u32) {
        self.post_event(bus, TRB_CMD_COMPLETION, cmd_trb_ptr, slot_id, cc, 0);
    }

    /// Execute queued Command Ring TRBs starting at `CRCR & !0x3F`.
    pub fn process_command_ring(&mut self, bus: &mut SystemBus) -> usize {
        if !self.cmd_pending || (self.usbcmd & USBCMD_RUN) == 0 {
            return 0;
        }
        self.cmd_pending = false;
        let mut ptr = self.crcr & !0x0F;
        let mut cycle = (self.crcr & 1) as u32;
        let mut processed = 0usize;

        for _ in 0..64 {
            let control = bus.read_phys_u32(ptr + 12);
            if (control & 1) != cycle {
                break;
            }
            let trb_type = (control >> 10) & 0x3F;
            if trb_type == TRB_LINK {
                // TRB_LINK: follow ring segment pointer and toggle cycle if TC (bit 1) set.
                let Some((next, next_cycle)) = follow_link_trb(bus, ptr, control, cycle) else {
                    break;
                };
                ptr = next;
                cycle = next_cycle;
                continue;
            }
            let slot_in = ((control >> 24) & 0xFF) as usize;

            let (slot_out, cc) = match trb_type {
                TRB_NOOP_CMD => (0u32, 1u32), // Success
                TRB_ENABLE_SLOT => {
                    if let Some(idx) = self.slots_used.iter().position(|u| !*u) {
                        self.slots_used[idx] = true;
                        ((idx + 1) as u32, 1u32)
                    } else {
                        (0, 9) // No Slots Available
                    }
                }
                TRB_DISABLE_SLOT => {
                    if slot_in >= 1 && slot_in <= MAX_SLOTS {
                        self.slots_used[slot_in - 1] = false;
                        (slot_in as u32, 1)
                    } else {
                        (0, 11) // Slot Not Enabled
                    }
                }
                TRB_ADDRESS_DEVICE => {
                    if slot_in >= 1 && slot_in <= MAX_SLOTS && self.slots_used[slot_in - 1] {
                        (slot_in as u32, 1)
                    } else {
                        (0, 11)
                    }
                }
                _ => (0, 5), // TRB Error
            };

            self.last_cmd_completion = Some((slot_out, cc));
            self.post_cmd_event(bus, ptr, slot_out, cc);
            self.usbsts |= USBSTS_EINT;
            if self.erstsz == 0 || (self.iman & IMAN_IE) != 0 {
                self.pending_irqs.push(IrqEvent {
                    line: self.irq_line,
                    asserted: true,
                });
            }
            ptr = ptr.wrapping_add(16);
            processed += 1;
        }
        self.crcr = (ptr & !0x0F) | u64::from(cycle);
        processed
    }

    fn read_reg32(&self, offset: u64) -> u32 {
        match offset {
            // CAPLENGTH = 0x20, HCIVERSION = 0x0110 (xHCI 1.1)
            0x00 => OP_BASE as u32 | (0x0110 << 16),
            // HCSPARAMS1: MaxSlots=16, MaxIntrs=1, MaxPorts=4
            0x04 => (MAX_SLOTS as u32) | (1 << 8) | ((MAX_PORTS as u32) << 24),
            0x08 => 0x0000_0001, // HCSPARAMS2
            0x0C => 0x0000_0000, // HCSPARAMS3
            0x10 => 0x0000_0001, // HCCPARAMS1: 64-bit addressing capable
            0x14 => DB_HOST as u32,
            0x18 => 0x2000, // RTSOFF
            OP_USBCMD => self.usbcmd,
            OP_USBSTS => self.usbsts,
            OP_PAGESIZE => 0x0000_0001, // 4 KiB
            OP_CRCR_LO => self.crcr as u32,
            OP_CRCR_HI => (self.crcr >> 32) as u32,
            OP_DCBAAP_LO => self.dcbaap as u32,
            OP_DCBAAP_HI => (self.dcbaap >> 32) as u32,
            OP_CONFIG => self.config,
            IR0_IMAN => self.iman,
            IR0_IMOD => self.imod,
            IR0_ERSTSZ => self.erstsz,
            IR0_ERSTBA_LO => self.erstba as u32,
            IR0_ERSTBA_HI => (self.erstba >> 32) as u32,
            IR0_ERDP_LO => self.erdp as u32,
            IR0_ERDP_HI => (self.erdp >> 32) as u32,
            off if (OP_PORTSC_BASE..OP_PORTSC_BASE + (MAX_PORTS as u64) * 16).contains(&off) => {
                let rel = off - OP_PORTSC_BASE;
                if rel.is_multiple_of(16) {
                    self.ports[(rel / 16) as usize]
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    fn write_reg32(&mut self, offset: u64, value: u32) {
        match offset {
            OP_USBCMD => {
                if (value & USBCMD_HCRST) != 0 {
                    self.reset_controller();
                    return;
                }
                self.usbcmd = value;
                if (value & USBCMD_RUN) != 0 {
                    self.usbsts &= !USBSTS_HCH;
                } else {
                    self.usbsts |= USBSTS_HCH;
                }
            }
            OP_USBSTS => {
                // RW1C status bits.
                self.usbsts &= !(value & USBSTS_EINT);
            }
            OP_CRCR_LO => self.crcr = (self.crcr & !0xFFFF_FFFF) | u64::from(value),
            OP_CRCR_HI => self.crcr = (self.crcr & 0xFFFF_FFFF) | (u64::from(value) << 32),
            OP_DCBAAP_LO => self.dcbaap = (self.dcbaap & !0xFFFF_FFFF) | u64::from(value),
            OP_DCBAAP_HI => self.dcbaap = (self.dcbaap & 0xFFFF_FFFF) | (u64::from(value) << 32),
            OP_CONFIG => self.config = value & 0xFF,
            IR0_IMAN => {
                // IP (bit 0) is RW1C, IE (bit 1) is RW.
                if (value & IMAN_IP) != 0 {
                    self.iman &= !IMAN_IP;
                }
                self.iman = (self.iman & IMAN_IP) | (value & IMAN_IE);
            }
            IR0_IMOD => self.imod = value,
            IR0_ERSTSZ => self.erstsz = value & 0xFFFF,
            IR0_ERSTBA_LO => self.erstba = (self.erstba & !0xFFFF_FFFF) | u64::from(value),
            IR0_ERSTBA_HI => self.erstba = (self.erstba & 0xFFFF_FFFF) | (u64::from(value) << 32),
            IR0_ERDP_LO => {
                // EHB (bit 3) is RW1C; mask low 4 bits in stored pointer.
                self.erdp = (self.erdp & !0xFFFF_FFFF) | u64::from(value & !0x0F);
            }
            IR0_ERDP_HI => self.erdp = (self.erdp & 0xFFFF_FFFF) | (u64::from(value) << 32),
            off if (OP_PORTSC_BASE..OP_PORTSC_BASE + (MAX_PORTS as u64) * 16).contains(&off) => {
                let rel = off - OP_PORTSC_BASE;
                if rel.is_multiple_of(16) {
                    let idx = (rel / 16) as usize;
                    // Port Reset (bit 4) enables connected port and sets PRC (bit 21).
                    if (value & (1 << 4)) != 0 && (self.ports[idx] & 1) != 0 {
                        self.ports[idx] |= (1 << 1) | (1 << 21); // PED | PRC
                        self.ports[idx] &= !(1 << 4);
                    }
                    // Clear RW1C change bits (CSC=17, PRC=21).
                    self.ports[idx] &= !(value & ((1 << 17) | (1 << 21)));
                }
            }
            DB_HOST => {
                self.cmd_pending = true;
            }
            DB_SLOT1 => {
                self.hid_pending = true;
            }
            _ => {}
        }
    }
}

impl IoDevice for XhciController {
    fn name(&self) -> &str {
        "xhci"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if size == 8 && offset.is_multiple_of(8) {
            u64::from(self.read_reg32(offset)) | (u64::from(self.read_reg32(offset + 4)) << 32)
        } else {
            let aligned = offset & !3;
            let shift = (offset & 3) * 8;
            u64::from(self.read_reg32(aligned) >> shift) & crate::system::bus::width_mask(size)
        }
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        if size == 8 && offset.is_multiple_of(8) {
            self.write_reg32(offset, value as u32);
            self.write_reg32(offset + 4, (value >> 32) as u32);
        } else {
            self.write_reg32(offset & !3, value as u32);
        }
    }

    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        std::mem::take(&mut self.pending_irqs)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::machine::PcMachine;

    #[test]
    fn xhci_reset_port_enable_and_command_ring() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut xhci = XhciController::new(14);

        // Capability header: CAPLENGTH=0x20 (1B), HCIVERSION=0x0110 (2B).
        assert_eq!(xhci.mmio_read(0x00, 4), 0x0110_0020);
        assert_eq!(xhci.mmio_read(0x00, 1), 0x20);
        assert_eq!(xhci.mmio_read(0x02, 2), 0x0110);
        // Reset port 0 -> enables port and sets PRC.
        xhci.mmio_write(OP_PORTSC_BASE, 4, 1 << 4);
        let p0 = xhci.mmio_read(OP_PORTSC_BASE, 4) as u32;
        assert_ne!(p0 & (1 << 1), 0); // PED
        assert_ne!(p0 & (1 << 21), 0); // PRC

        // Program Event Ring Segment Table (ERST) with 2 entries to verify wrap + cycle flip.
        let erst = 0x2000u64;
        let ev_ring = 0x3000u64;
        bus.write_phys_u64(erst, ev_ring);
        bus.write_phys_u32(erst + 8, 2);
        xhci.mmio_write(IR0_ERSTSZ, 4, 1);
        xhci.mmio_write(IR0_ERSTBA_LO, 8, erst);
        xhci.mmio_write(IR0_ERDP_LO, 8, ev_ring);
        xhci.mmio_write(IR0_IMAN, 4, u64::from(IMAN_IE));

        // Program Command Ring with Enable Slot, Address Device(1), No-Op.
        let ring = 0x1000u64;
        bus.write_phys_u32(ring + 12, (TRB_ENABLE_SLOT << 10) | 1);
        bus.write_phys_u32(ring + 16 + 12, (TRB_ADDRESS_DEVICE << 10) | (1 << 24) | 1);
        bus.write_phys_u32(ring + 32 + 12, (TRB_NOOP_CMD << 10) | 1);
        xhci.mmio_write(OP_CONFIG, 4, 16);
        xhci.mmio_write(OP_CRCR_LO, 8, ring | 1);
        xhci.mmio_write(OP_USBCMD, 4, u64::from(USBCMD_RUN));
        xhci.mmio_write(DB_HOST, 4, 0);

        assert_eq!(xhci.process_command_ring(&mut bus), 3);
        assert!(xhci.slot_enabled(1));
        assert_eq!(xhci.last_completion(), Some((0, 1)));
        assert_eq!(xhci.poll_irqs().len(), 3);
        // Verify Event Ring completion TRB[1] (Address Device, slot=1, cc=1, cycle=1)
        // and wrap-around TRB[0] overwritten by command 3 with flipped cycle bit (0)!
        assert_eq!(bus.read_phys_u64(ev_ring + 16), ring + 16);
        assert_eq!(bus.read_phys_u32(ev_ring + 16 + 8) >> 24, 1);
        assert_eq!(
            bus.read_phys_u32(ev_ring + 16 + 12),
            (TRB_CMD_COMPLETION << 10) | (1 << 24) | 1
        );
        assert_eq!(bus.read_phys_u64(ev_ring), ring + 32);
        assert_eq!(
            bus.read_phys_u32(ev_ring + 12),
            (TRB_CMD_COMPLETION << 10) // cycle bit flipped to 0 after wrap!
        );
        assert_ne!(xhci.mmio_read(IR0_IMAN, 4) as u32 & IMAN_IP, 0);
        xhci.mmio_write(IR0_IMAN, 4, u64::from(IMAN_IP | IMAN_IE));
        assert_eq!(xhci.mmio_read(IR0_IMAN, 4) as u32 & IMAN_IP, 0);

        // PcMachine attach smoke check.
        let mut m = PcMachine::new(0x40_0000).unwrap();
        assert!(m.attach_xhci(14).is_ok());
        assert_eq!(m.bus.read_phys_u32(XHCI_DEFAULT_BASE), 0x0110_0020);
    }

    #[test]
    fn xhci_hid_keyboard_transfer_ring_delivers_report_and_event() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut xhci = XhciController::new(14);

        let erst = 0x2000u64;
        let ev_ring = 0x3000u64;
        let tx_ring = 0x4000u64;
        let kbd_buf = 0x5000u64;
        bus.write_phys_u64(erst, ev_ring);
        bus.write_phys_u32(erst + 8, 4);
        xhci.mmio_write(IR0_ERSTSZ, 4, 1);
        xhci.mmio_write(IR0_ERSTBA_LO, 8, erst);
        xhci.mmio_write(IR0_IMAN, 4, u64::from(IMAN_IE));
        xhci.mmio_write(OP_USBCMD, 4, u64::from(USBCMD_RUN));

        // Queue one TRB_NORMAL receiving 8 bytes into `kbd_buf`.
        bus.write_phys_u64(tx_ring, kbd_buf);
        bus.write_phys_u32(tx_ring + 8, 8);
        bus.write_phys_u32(tx_ring + 12, (TRB_NORMAL << 10) | 1);
        xhci.attach_hid_transfer_ring(tx_ring, 1);

        // Press 'A' (HID usage 0x04) with Left Shift (mod 0x02).
        let report = [0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
        xhci.push_hid_key_report(report);
        xhci.mmio_write(DB_SLOT1, 4, 1);
        assert_eq!(xhci.process_hid_transfers(&mut bus), 1);

        let mut got = [0u8; 8];
        bus.read_phys_bytes(kbd_buf, &mut got).unwrap();
        assert_eq!(got, report);
        assert_eq!(bus.read_phys_u64(ev_ring), tx_ring);
        assert_eq!(
            bus.read_phys_u32(ev_ring + 12),
            (TRB_TRANSFER_EVENT << 10) | (1 << 24) | 1
        );
        assert_eq!(xhci.poll_irqs().len(), 1);

        // Reset clears queued HID reports and ring state.
        xhci.push_hid_key_report(report);
        xhci.mmio_write(OP_USBCMD, 4, u64::from(USBCMD_HCRST));
        assert_eq!(xhci.process_hid_transfers(&mut bus), 0);
        assert!(xhci.hid_reports.is_empty());
        assert_eq!(xhci.hid_ring, 0);
    }

    #[test]
    fn xhci_command_ring_preserves_16b_dequeue_ptr_and_follows_link_trb() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut xhci = XhciController::new(14);
        let ring = 0x1000u64;
        // TRB[0]: Enable Slot (cycle=1)
        bus.write_phys_u32(ring + 12, (TRB_ENABLE_SLOT << 10) | 1);
        // TRB[1]: Link TRB -> ring, Toggle Cycle (bit 1) = 1, cycle = 1
        bus.write_phys_u64(ring + 16, ring);
        bus.write_phys_u32(ring + 16 + 12, (6 << 10) | (1 << 1) | 1);

        xhci.mmio_write(OP_CRCR_LO, 8, ring | 1);
        xhci.mmio_write(OP_USBCMD, 4, u64::from(USBCMD_RUN));
        xhci.mmio_write(DB_HOST, 4, 0);
        assert_eq!(xhci.process_command_ring(&mut bus), 1);
        assert!(xhci.slot_enabled(1));
        assert!(!xhci.slot_enabled(2));

        // Second doorbell with no new cycle=0 TRB must NOT replay TRB[0].
        xhci.mmio_write(DB_HOST, 4, 0);
        assert_eq!(xhci.process_command_ring(&mut bus), 0);
        assert!(!xhci.slot_enabled(2));

        // Post a new Enable Slot at TRB[0] with flipped cycle=0 -> allocates slot 2!
        bus.write_phys_u32(ring + 12, TRB_ENABLE_SLOT << 10);
        xhci.mmio_write(DB_HOST, 4, 0);
        assert_eq!(xhci.process_command_ring(&mut bus), 1);
        assert!(xhci.slot_enabled(2));
    }

    #[test]
    fn xhci_hid_transfer_ring_follows_trb_link_and_toggles_cycle() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut xhci = XhciController::new(14);
        let ring = 0x2000u64;
        let buf_a = 0x3000u64;
        let buf_b = 0x3100u64;

        // TRB[0]: Normal (8 bytes, cycle=1) -> buf_a
        bus.write_phys_u64(ring, buf_a);
        bus.write_phys_u32(ring + 8, 8);
        bus.write_phys_u32(ring + 12, (TRB_NORMAL << 10) | 1);
        // TRB[1]: Link -> ring, Toggle Cycle (bit 1)=1, cycle=1
        bus.write_phys_u64(ring + 16, ring);
        bus.write_phys_u32(ring + 16 + 12, (TRB_LINK << 10) | (1 << 1) | 1);

        xhci.attach_hid_transfer_ring(ring, 1);
        xhci.mmio_write(OP_USBCMD, 4, u64::from(USBCMD_RUN));
        let r1 = [0x02, 0, 0x04, 0, 0, 0, 0, 0];
        xhci.push_hid_key_report(r1);
        xhci.mmio_write(DB_SLOT1, 4, 0);
        assert_eq!(xhci.process_hid_transfers(&mut bus), 1);
        let mut out_a = [0u8; 8];
        bus.read_phys_bytes(buf_a, &mut out_a).unwrap();
        assert_eq!(out_a, r1);

        // Reuse TRB[0] with flipped cycle=0 -> buf_b; link TRB must advance and toggle cycle!
        bus.write_phys_u64(ring, buf_b);
        bus.write_phys_u32(ring + 8, 8);
        bus.write_phys_u32(ring + 12, TRB_NORMAL << 10);
        let r2 = [0x00, 0, 0x05, 0, 0, 0, 0, 0];
        xhci.push_hid_key_report(r2);
        xhci.mmio_write(DB_SLOT1, 4, 0);
        assert_eq!(xhci.process_hid_transfers(&mut bus), 1);
        let mut out_b = [0u8; 8];
        bus.read_phys_bytes(buf_b, &mut out_b).unwrap();
        assert_eq!(out_b, r2);
    }
}
