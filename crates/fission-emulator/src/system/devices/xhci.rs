//! Cleanroom xHCI 1.1 host controller with an empty root hub.
//!
//! Reference: eXtensible Host Controller Interface for Universal Serial Bus
//! (xHCI) Revision 1.1 (Capability `0x00..=0x1F`, Operational `0x20..`,
//! Port Register Set starting at `OP + 0x400`, Runtime at `0x2000`, Doorbell
//! Array at `0x1000`).
//!
//! The controller runs the command ring and one interrupter with a one-segment
//! event ring. No USB device can be attached: every port reports itself empty,
//! there are no transfer rings, and Address Device ends with a USB Transaction
//! Error. There is no Supported Protocol capability, without which a full
//! driver finds no root hub ports to use and gives the controller up. Commands
//! other than No-Op, Enable Slot, Disable Slot and Address Device end with a
//! TRB Error. Ring addresses that are not RAM set `USBSTS.HSE` and stop the
//! controller. Command Stop and Abort have nothing to act on, since commands
//! complete as they are read.

use std::any::Any;

use crate::system::bus::{BusError, IoDevice, IrqEvent, PhysMemory};
use crate::system::devices::dma::{
    IrqPin, guest_addr, read_dwords, set_high, set_low, write_dwords,
};

pub const XHCI_DEFAULT_BASE: u64 = 0xFEB4_0000;
pub const XHCI_MMIO_SIZE: u64 = 0x4000;

const OP_BASE: u64 = 0x20;
const OP_USBCMD: u64 = OP_BASE;
const OP_USBSTS: u64 = OP_BASE + 0x04;
const OP_PAGESIZE: u64 = OP_BASE + 0x08;
const OP_CRCR_LO: u64 = OP_BASE + 0x18;
const OP_CRCR_HI: u64 = OP_BASE + 0x1C;
const OP_DCBAAP_LO: u64 = OP_BASE + 0x30;
const OP_DCBAAP_HI: u64 = OP_BASE + 0x34;
const OP_CONFIG: u64 = OP_BASE + 0x38;
const OP_PORTSC_BASE: u64 = OP_BASE + 0x400;
const OP_PORTSC_END: u64 = OP_PORTSC_BASE + MAX_PORTS as u64 * 16;

const DB_HOST: u64 = 0x1000;

const USBCMD_RUN: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_HSE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
/// Port Power on, link state RxDetect, nothing connected.
const PORTSC_EMPTY: u32 = (1 << 9) | (5 << 5);

const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_NOOP_CMD: u32 = 23;
const TRB_CMD_COMPLETION: u32 = 33;

const CC_SUCCESS: u32 = 1;
const CC_USB_TRANSACTION_ERROR: u32 = 4;
const CC_TRB_ERROR: u32 = 5;
const CC_NO_SLOTS: u32 = 9;
const CC_SLOT_NOT_ENABLED: u32 = 11;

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
/// Command ring TRBs, links included, read in one service call.
const TRBS_PER_SERVICE: usize = 64;

/// Everything a host controller reset clears.
#[derive(Debug, Default)]
struct Regs {
    usbcmd: u32,
    /// `USBSTS` without HCH, which mirrors `USBCMD.R/S`.
    usbsts: u32,
    dcbaap: u64,
    config: u32,
    /// Next command TRB and the cycle state that marks it valid.
    cmd_ring: u64,
    cmd_cycle: bool,
    cmd_pending: bool,
    slots: [bool; MAX_SLOTS],
    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    /// Event ring enqueue index and producer cycle state (inverted, so that
    /// the reset value is cycle 1).
    event_index: u32,
    event_cycle_low: bool,
}

/// Cleanroom xHCI 1.1 controller: command ring, event ring, empty ports.
pub struct XhciController {
    irq: IrqPin,
    regs: Regs,
}

impl XhciController {
    pub fn new(irq_line: u8) -> Self {
        Self {
            irq: IrqPin::new(irq_line),
            regs: Regs::default(),
        }
    }

    fn update_irq(&mut self) {
        let regs = &self.regs;
        self.irq.set(
            regs.iman & (IMAN_IP | IMAN_IE) == IMAN_IP | IMAN_IE && regs.usbcmd & USBCMD_INTE != 0,
        );
    }

    /// Append a command completion event. `false` when the ring is full and the
    /// command has to wait.
    fn post_completion(
        &mut self,
        mem: &mut PhysMemory,
        command: u64,
        slot: u32,
        code: u32,
    ) -> Result<bool, BusError> {
        let regs = &mut self.regs;
        // HCSPARAMS2.ERST Max: a single segment of 16 to 4096 TRBs, described
        // by the first entry.
        let base = mem.read_u64(regs.erstba)? & !0x3F;
        let size = mem.read_u32(guest_addr(regs.erstba, 8)?)? & 0xFFFF;
        if regs.erstsz != 1 || !(16..=4096).contains(&size) || regs.event_index >= size {
            return Err(BusError::InvalidRange {
                start: base,
                len: u64::from(size),
            });
        }
        let next = (regs.event_index + 1) % size;
        if guest_addr(base, u64::from(next) * 16)? == regs.erdp {
            return Ok(false);
        }
        let cycle = u32::from(!regs.event_cycle_low);
        let mut trb = [0u8; 16];
        trb[0..8].copy_from_slice(&command.to_le_bytes());
        trb[8..12].copy_from_slice(&(code << 24).to_le_bytes());
        let control = (TRB_CMD_COMPLETION << 10) | (slot << 24) | cycle;
        trb[12..16].copy_from_slice(&control.to_le_bytes());
        mem.write_bytes(guest_addr(base, u64::from(regs.event_index) * 16)?, &trb)?;
        regs.event_index = next;
        if next == 0 {
            regs.event_cycle_low = !regs.event_cycle_low;
        }
        regs.iman |= IMAN_IP;
        regs.usbsts |= USBSTS_EINT;
        Ok(true)
    }

    /// Execute a command and return the slot it concerns and its completion code.
    fn execute(&mut self, control: u32) -> (u32, u32) {
        let slot = control >> 24;
        let enabled = (slot as usize)
            .checked_sub(1)
            .and_then(|index| self.regs.slots.get_mut(index));
        match (control >> 10) & 0x3F {
            TRB_NOOP_CMD => (0, CC_SUCCESS),
            TRB_ENABLE_SLOT => {
                let usable = (self.regs.config as usize).min(MAX_SLOTS);
                match self.regs.slots[..usable].iter().position(|used| !used) {
                    Some(index) => {
                        self.regs.slots[index] = true;
                        (index as u32 + 1, CC_SUCCESS)
                    }
                    None => (0, CC_NO_SLOTS),
                }
            }
            command @ (TRB_DISABLE_SLOT | TRB_ADDRESS_DEVICE) => match enabled {
                Some(used) if *used => {
                    if command == TRB_DISABLE_SLOT {
                        *used = false;
                        (slot, CC_SUCCESS)
                    } else {
                        // Nothing is connected to answer SET_ADDRESS.
                        (slot, CC_USB_TRANSACTION_ERROR)
                    }
                }
                _ => (slot, CC_SLOT_NOT_ENABLED),
            },
            _ => (slot, CC_TRB_ERROR),
        }
    }

    fn run_command_ring(&mut self, mem: &mut PhysMemory) -> Result<(), BusError> {
        for _ in 0..TRBS_PER_SERVICE {
            let trb = self.regs.cmd_ring;
            let control = mem.read_u32(guest_addr(trb, 12)?)?;
            if (control & 1 != 0) != self.regs.cmd_cycle {
                self.regs.cmd_pending = false;
                return Ok(());
            }
            if (control >> 10) & 0x3F == TRB_LINK {
                self.regs.cmd_ring = mem.read_u64(trb)? & !0x0F;
                // Toggle Cycle.
                self.regs.cmd_cycle ^= control & 2 != 0;
                continue;
            }
            // Check for room before the command takes effect.
            let slots = self.regs.slots;
            let (slot, code) = self.execute(control);
            if !self.post_completion(mem, trb, slot, code)? {
                self.regs.slots = slots;
                return Ok(());
            }
            self.regs.cmd_ring = guest_addr(trb, 16)?;
        }
        Ok(())
    }

    fn read_reg32(&self, offset: u64) -> u32 {
        let regs = &self.regs;
        match offset {
            // CAPLENGTH = 0x20, HCIVERSION = 0x0110 (xHCI 1.1)
            0x00 => OP_BASE as u32 | (0x0110 << 16),
            // HCSPARAMS1: MaxSlots=16, MaxIntrs=1, MaxPorts=4
            0x04 => (MAX_SLOTS as u32) | (1 << 8) | ((MAX_PORTS as u32) << 24),
            0x08 => 0x0000_0001, // HCSPARAMS2: IST=1, ERST Max=0 (1 segment)
            0x0C => 0x0000_0000, // HCSPARAMS3
            0x10 => 0x0000_0001, // HCCPARAMS1: 64-bit addressing capable
            0x14 => DB_HOST as u32,
            0x18 => RTS_BASE as u32,
            OP_USBCMD => regs.usbcmd,
            OP_USBSTS if regs.usbcmd & USBCMD_RUN == 0 => regs.usbsts | USBSTS_HCH,
            OP_USBSTS => regs.usbsts,
            OP_PAGESIZE => 0x0000_0001, // 4 KiB
            // The command ring pointer reads as 0, and no command is running.
            OP_CRCR_LO | OP_CRCR_HI => 0,
            OP_DCBAAP_LO => regs.dcbaap as u32,
            OP_DCBAAP_HI => (regs.dcbaap >> 32) as u32,
            OP_CONFIG => regs.config,
            IR0_IMAN => regs.iman,
            IR0_IMOD => regs.imod,
            IR0_ERSTSZ => regs.erstsz,
            IR0_ERSTBA_LO => regs.erstba as u32,
            IR0_ERSTBA_HI => (regs.erstba >> 32) as u32,
            IR0_ERDP_LO => regs.erdp as u32,
            IR0_ERDP_HI => (regs.erdp >> 32) as u32,
            OP_PORTSC_BASE..OP_PORTSC_END if offset.is_multiple_of(16) => PORTSC_EMPTY,
            _ => 0,
        }
    }

    fn write_reg32(&mut self, offset: u64, value: u32) {
        let regs = &mut self.regs;
        match offset {
            OP_USBCMD if value & USBCMD_HCRST != 0 => *regs = Regs::default(),
            OP_USBCMD => {
                regs.usbcmd = value & (USBCMD_RUN | USBCMD_INTE);
                if regs.usbsts & USBSTS_HSE != 0 {
                    // Only a reset restarts a controller stopped by an error.
                    regs.usbcmd &= !USBCMD_RUN;
                }
            }
            // HSE stays until the reset it asks for.
            OP_USBSTS => regs.usbsts &= !(value & USBSTS_EINT),
            OP_CRCR_LO => {
                set_low(&mut regs.cmd_ring, value & !0x3F);
                regs.cmd_cycle = value & 1 != 0;
            }
            OP_CRCR_HI => set_high(&mut regs.cmd_ring, value),
            OP_DCBAAP_LO => set_low(&mut regs.dcbaap, value & !0x3F),
            OP_DCBAAP_HI => set_high(&mut regs.dcbaap, value),
            OP_CONFIG => regs.config = value & 0xFF,
            IR0_IMAN => {
                // IP is write 1 to clear, IE is read-write.
                regs.iman = (regs.iman & IMAN_IP & !value) | (value & IMAN_IE);
            }
            IR0_IMOD => regs.imod = value,
            IR0_ERSTSZ => regs.erstsz = value & 0xFFFF,
            IR0_ERSTBA_LO => {
                set_low(&mut regs.erstba, value & !0x3F);
                regs.event_index = 0;
                regs.event_cycle_low = false;
            }
            IR0_ERSTBA_HI => set_high(&mut regs.erstba, value),
            IR0_ERDP_LO => set_low(&mut regs.erdp, value & !0x0F),
            IR0_ERDP_HI => set_high(&mut regs.erdp, value),
            DB_HOST => regs.cmd_pending = true,
            _ => {}
        }
        self.update_irq();
    }
}

impl IoDevice for XhciController {
    fn name(&self) -> &str {
        "xhci"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        read_dwords(offset, size, |reg| self.read_reg32(reg))
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        write_dwords(offset, size, value, |reg, v| self.write_reg32(reg, v));
    }

    fn service_dma(&mut self, mem: &mut PhysMemory) {
        if !self.regs.cmd_pending || self.regs.usbcmd & USBCMD_RUN == 0 {
            return;
        }
        if self.run_command_ring(mem).is_err() {
            self.regs.cmd_pending = false;
            self.regs.usbsts |= USBSTS_HSE;
            self.regs.usbcmd &= !USBCMD_RUN;
        }
        self.update_irq();
    }

    fn reset(&mut self) {
        self.regs = Regs::default();
        self.update_irq();
    }

    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        self.irq.take_events()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
