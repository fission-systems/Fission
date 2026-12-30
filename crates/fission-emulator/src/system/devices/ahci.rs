//! Cleanroom AHCI / SATA HBA controller (one port, 32 command slots).
//!
//! Reference: Serial ATA AHCI 1.3.1 (generic host control registers
//! `0x00..=0x28`, port 0 registers `0x100..=0x17F`) and ATA8-ACS.
//!
//! The port runs commands only while `PxCMD.ST` is set, one at a time from the
//! lowest issued slot. A failed command sets a fatal bit in `PxIS` (`TFES` for
//! a device error, `HBFS` for memory that is not DMA-able, `OFS` for a PRD
//! table shorter than the data), leaves its `PxCI` bit set, and stops the port
//! until software clears `ST`, as AHCI 6.2.2 requires.
//!
//! Supported commands are IDENTIFY DEVICE, the PIO and DMA reads and writes in
//! both address sizes, and FLUSH CACHE (EXT); others abort. NCQ, port
//! multipliers, ATAPI, hot plug and MSI are not implemented and not advertised.
//! Descriptor-processed interrupts (`PxIS.DPS`) are not raised.

use std::any::Any;

use crate::system::bus::{BusError, IoDevice, IrqEvent, PhysMemory};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE, identify_data};
use crate::system::devices::dma::{
    DiskTransfer, IrqPin, SERVICE_BYTES, SgList, TransferError, guest_addr, on_disk, read_dwords,
    set_high, set_low, write_dwords,
};

pub const AHCI_DEFAULT_BASE: u64 = 0xFEB0_0000;
pub const AHCI_MMIO_SIZE: u64 = 0x1100;

const REG_CAP: u64 = 0x00;
const REG_GHC: u64 = 0x04;
const REG_IS: u64 = 0x08;
const REG_PI: u64 = 0x0C;
const REG_VS: u64 = 0x10;

const P0_CLB: u64 = 0x100;
const P0_CLBU: u64 = 0x104;
const P0_FB: u64 = 0x108;
const P0_FBU: u64 = 0x10C;
const P0_IS: u64 = 0x110;
const P0_IE: u64 = 0x114;
const P0_CMD: u64 = 0x118;
const P0_TFD: u64 = 0x120;
const P0_SIG: u64 = 0x124;
const P0_SSTS: u64 = 0x128;
const P0_SCTL: u64 = 0x12C;
const P0_SERR: u64 = 0x130;
const P0_CI: u64 = 0x138;

const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;

const CMD_ST: u32 = 1 << 0;
const CMD_SUD: u32 = 1 << 1;
const CMD_POD: u32 = 1 << 2;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;

const IS_DHRS: u32 = 1 << 0;
const IS_PSS: u32 = 1 << 1;
const IS_OFS: u32 = 1 << 24;
const IS_HBFS: u32 = 1 << 29;
const IS_TFES: u32 = 1 << 30;
/// Implemented bits of `PxIE`.
const IE_WRITABLE: u32 = 0xFDC0_00FF;

/// Received FIS area offsets.
const FIS_PIO_SETUP: u64 = 0x20;
const FIS_D2H: u64 = 0x40;

const SATA_SIG_ATA: u32 = 0x0000_0101;

const ATA_READY: u8 = 0x50; // DRDY | DSC
const ATA_BUSY: u8 = 0x80;
const ATA_ERR: u8 = 0x01;
const ER_ABRT: u8 = 1 << 2;
const ER_IDNF: u8 = 1 << 4;
const ER_UNC: u8 = 1 << 6;

/// How a command moves data and reports its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    /// Ends with a D2H Register FIS.
    Dma,
    /// Data to the host is announced by a PIO Setup FIS instead.
    PioIn,
}

/// A command whose data is still moving.
#[derive(Debug)]
struct Command {
    protocol: Protocol,
    bytes: u32,
    transfer: DiskTransfer,
}

/// Why a command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The device reports this Error register value.
    Device(u8),
    /// The HBA could not access guest memory.
    HostBus,
    /// The PRD table does not cover the data.
    Overflow,
}

impl From<BusError> for Failure {
    fn from(_: BusError) -> Self {
        Self::HostBus
    }
}

/// Everything an HBA reset clears.
#[derive(Debug)]
struct Regs {
    ghc: u32,
    is: u32,
    p_is: u32,
    p_ie: u32,
    p_cmd: u32,
    p_tfd: u32,
    p_sctl: u32,
    p_serr: u32,
    p_ci: u32,
    /// Slot, header address and command FIS of the last command started.
    slot: u32,
    header: u64,
    fis: [u8; 20],
    /// A fatal error stopped the port until `PxCMD.ST` is cleared.
    halted: bool,
    active: Option<Command>,
}

impl Regs {
    fn reset() -> Self {
        Self {
            ghc: GHC_AE,
            is: 0,
            p_is: 0,
            p_ie: 0,
            p_cmd: 0,
            p_tfd: u32::from(ATA_READY),
            p_sctl: 0,
            p_serr: 0,
            p_ci: 0,
            slot: 0,
            header: 0,
            fis: [0; 20],
            halted: false,
            active: None,
        }
    }
}

/// Single-port cleanroom AHCI controller backed by [`BlockBackend`].
pub struct AhciController {
    disk: Box<dyn BlockBackend>,
    irq: IrqPin,
    /// Command list and received FIS bases, which an HBA reset keeps.
    clb: u64,
    fb: u64,
    regs: Regs,
}

impl AhciController {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            irq: IrqPin::new(irq_line),
            clb: 0,
            fb: 0,
            regs: Regs::reset(),
        }
    }

    fn update_irq(&mut self) {
        if (self.regs.p_is & self.regs.p_ie) != 0 {
            self.regs.is |= 1;
        }
        self.irq
            .set((self.regs.ghc & GHC_IE) != 0 && self.regs.is != 0);
    }

    /// Fetch and start the command in `regs.slot`. `None` when it is already done.
    fn start(&mut self, mem: &mut PhysMemory) -> Result<Option<Command>, Failure> {
        self.regs.fis = [0; 20];
        let header = guest_addr(self.clb, u64::from(self.regs.slot) * 32)?;
        self.regs.header = header;
        let prdtl = mem.read_u16(guest_addr(header, 2)?)?;
        let table = mem.read_u64(guest_addr(header, 8)?)? & !0x7F;
        mem.read_bytes(table, &mut self.regs.fis)?;
        self.regs.p_tfd = u32::from(ATA_BUSY | ATA_READY);
        let fis = self.regs.fis;
        if fis[0] != 0x27 {
            return Err(Failure::Device(ER_ABRT));
        }
        if (fis[1] & 0x80) == 0 {
            // Device control update (software reset); it has no completion FIS.
            self.regs.p_tfd = u32::from(ATA_READY) | (1 << 8);
            self.regs.p_ci &= !(1 << self.regs.slot);
            return Ok(None);
        }

        let opcode = fis[2];
        let extended = matches!(opcode, 0x24 | 0x25 | 0x34 | 0x35);
        let mut lba = u64::from(fis[4]) | (u64::from(fis[5]) << 8) | (u64::from(fis[6]) << 16);
        let mut sectors = u32::from(fis[12]);
        if extended {
            lba |=
                (u64::from(fis[8]) << 24) | (u64::from(fis[9]) << 32) | (u64::from(fis[10]) << 40);
            sectors |= u32::from(fis[13]) << 8;
        } else {
            lba |= u64::from(fis[7] & 0x0F) << 24;
        }
        if sectors == 0 {
            sectors = if extended { 0x1_0000 } else { 0x100 };
        }
        let (protocol, to_disk) = match opcode {
            0x25 | 0xC8 => (Protocol::Dma, false),
            0x35 | 0xCA | 0x30 | 0x34 => (Protocol::Dma, true),
            0x20 | 0x24 => (Protocol::PioIn, false),
            0xEC => {
                let data = identify_data(self.disk.sector_count(), true);
                read_prdt(mem, table, prdtl, data.len() as u64)?.write(mem, &data)?;
                self.finish(mem, Protocol::PioIn, data.len() as u32)?;
                return Ok(None);
            }
            0xE7 | 0xEA => {
                self.disk.flush().map_err(|_| Failure::Device(ER_ABRT))?;
                self.finish(mem, Protocol::Dma, 0)?;
                return Ok(None);
            }
            _ => return Err(Failure::Device(ER_ABRT)),
        };
        if !on_disk(self.disk.as_ref(), lba, u64::from(sectors)) {
            return Err(Failure::Device(ER_IDNF));
        }
        let bytes = sectors * SECTOR_SIZE as u32;
        let sg = read_prdt(mem, table, prdtl, u64::from(bytes))?;
        Ok(Some(Command {
            protocol,
            bytes,
            transfer: DiskTransfer::new(sg, lba, sectors, to_disk),
        }))
    }

    /// Report the success of the current command.
    fn finish(
        &mut self,
        mem: &mut PhysMemory,
        protocol: Protocol,
        bytes: u32,
    ) -> Result<(), Failure> {
        mem.write_bytes(guest_addr(self.regs.header, 4)?, &bytes.to_le_bytes())?;
        self.regs.p_tfd = u32::from(ATA_READY);
        self.post_fis(mem, protocol, 0)?;
        self.regs.p_ci &= !(1 << self.regs.slot);
        Ok(())
    }

    /// Store the FIS the device ends a command with, and its interrupt bit.
    fn post_fis(
        &mut self,
        mem: &mut PhysMemory,
        protocol: Protocol,
        error: u8,
    ) -> Result<(), Failure> {
        let status = self.regs.p_tfd as u8;
        let mut fis = [0u8; 20];
        // The device returns the address, device and count registers.
        fis[4..14].copy_from_slice(&self.regs.fis[4..14]);
        fis[11] = 0;
        fis[1] = 1 << 6; // Interrupt.
        fis[2] = status;
        fis[3] = error;
        let (offset, interrupt) = match protocol {
            Protocol::Dma => {
                fis[0] = 0x34;
                (FIS_D2H, IS_DHRS)
            }
            Protocol::PioIn => {
                fis[0] = 0x5F;
                fis[1] |= 1 << 5; // Device to host.
                fis[15] = status; // Status after the data.
                fis[16..18].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
                (FIS_PIO_SETUP, IS_PSS)
            }
        };
        self.regs.p_is |= interrupt;
        if (self.regs.p_cmd & CMD_FRE) != 0 {
            mem.write_bytes(guest_addr(self.fb, offset)?, &fis)?;
        }
        Ok(())
    }

    /// Stop the port on a failed command.
    fn fail(&mut self, mem: &mut PhysMemory, failure: Failure) {
        self.regs.halted = true;
        let failure = match failure {
            Failure::Device(error) => {
                self.regs.p_tfd = u32::from(ATA_READY | ATA_ERR) | (u32::from(error) << 8);
                self.regs.p_is |= IS_TFES;
                match self.post_fis(mem, Protocol::Dma, error) {
                    Ok(()) => return,
                    Err(failure) => failure,
                }
            }
            other => other,
        };
        self.regs.p_is |= if failure == Failure::Overflow {
            IS_OFS
        } else {
            IS_HBFS
        };
    }

    fn write_port_cmd(&mut self, value: u32) {
        let was_started = (self.regs.p_cmd & CMD_ST) != 0;
        self.regs.p_cmd = value & (CMD_ST | CMD_FRE);
        if was_started && (value & CMD_ST) == 0 {
            // Stopping the port drops its commands and ends the error state.
            self.regs.p_ci = 0;
            self.regs.active = None;
            self.regs.halted = false;
            self.regs.slot = 0;
            self.regs.p_tfd &= !u32::from(ATA_BUSY);
        }
    }

    fn read_reg(&self, offset: u64) -> u32 {
        let regs = &self.regs;
        match offset {
            // 1 port (NP=0), 32 command slots (NCS=31), AHCI only (SAM), Gen3, S64A.
            REG_CAP => (1 << 31) | (3 << 20) | (1 << 18) | (31 << 8),
            REG_GHC => regs.ghc,
            REG_IS => regs.is,
            REG_PI => 1, // Port 0 implemented.
            REG_VS => 0x0001_0301,
            P0_CLB => self.clb as u32,
            P0_CLBU => (self.clb >> 32) as u32,
            P0_FB => self.fb as u32,
            P0_FBU => (self.fb >> 32) as u32,
            P0_IS => regs.p_is,
            P0_IE => regs.p_ie,
            P0_CMD => {
                let mut cmd = regs.p_cmd | CMD_SUD | CMD_POD | (regs.slot << 8);
                if (regs.p_cmd & CMD_FRE) != 0 {
                    cmd |= CMD_FR;
                }
                if (regs.p_cmd & CMD_ST) != 0 {
                    cmd |= CMD_CR;
                }
                cmd
            }
            P0_TFD => regs.p_tfd,
            P0_SIG => SATA_SIG_ATA,
            // DET=3 (device present + PHY), SPD=3 (Gen3), IPM=1 (active).
            P0_SSTS => 0x0000_0133,
            P0_SCTL => regs.p_sctl,
            P0_SERR => regs.p_serr,
            P0_CI => regs.p_ci,
            _ => 0,
        }
    }

    fn write_reg(&mut self, offset: u64, value: u32) {
        match offset {
            REG_GHC if (value & GHC_HR) != 0 => self.regs = Regs::reset(),
            REG_GHC => self.regs.ghc = (value & GHC_IE) | GHC_AE,
            REG_IS => self.regs.is &= !value,
            P0_CLB => set_low(&mut self.clb, value & !0x3FF),
            P0_CLBU => set_high(&mut self.clb, value),
            P0_FB => set_low(&mut self.fb, value & !0xFF),
            P0_FBU => set_high(&mut self.fb, value),
            P0_IS => self.regs.p_is &= !value,
            P0_IE => self.regs.p_ie = value & IE_WRITABLE,
            P0_CMD => self.write_port_cmd(value),
            P0_SCTL => self.regs.p_sctl = value & 0xFFF,
            P0_SERR => self.regs.p_serr &= !value,
            // Commands can be issued only to a started port.
            P0_CI if (self.regs.p_cmd & CMD_ST) != 0 => self.regs.p_ci |= value,
            _ => {}
        }
        self.update_irq();
    }
}

/// Collect PRD entries until they cover `bytes`.
fn read_prdt(mem: &PhysMemory, table: u64, prdtl: u16, bytes: u64) -> Result<SgList, Failure> {
    let mut segments = Vec::new();
    let mut covered = 0u64;
    for index in 0..u64::from(prdtl) {
        if covered >= bytes {
            break;
        }
        let entry = guest_addr(table, 0x80 + index * 16)?;
        let len = (mem.read_u32(guest_addr(entry, 12)?)? & 0x003F_FFFF) + 1;
        segments.push((mem.read_u64(entry)?, len));
        covered += u64::from(len);
    }
    if covered < bytes {
        return Err(Failure::Overflow);
    }
    Ok(SgList::new(segments))
}

impl IoDevice for AhciController {
    fn name(&self) -> &str {
        "ahci"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        read_dwords(offset, size, |reg| self.read_reg(reg))
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        write_dwords(offset, size, value, |reg, v| self.write_reg(reg, v));
    }

    fn service_dma(&mut self, mem: &mut PhysMemory) {
        let mut budget = SERVICE_BYTES;
        // At most one command starts per call; its data may take several.
        if self.regs.active.is_none() && self.regs.p_ci != 0 && !self.regs.halted {
            self.regs.slot = self.regs.p_ci.trailing_zeros();
            match self.start(mem) {
                Ok(command) => self.regs.active = command,
                Err(failure) => self.fail(mem, failure),
            }
            self.update_irq();
        }
        let Some(mut command) = self.regs.active.take() else {
            return;
        };
        let result = match command.transfer.run(self.disk.as_mut(), mem, &mut budget) {
            Ok(false) => {
                self.regs.active = Some(command);
                return;
            }
            Ok(true) => self.finish(mem, command.protocol, command.bytes),
            Err(TransferError::Memory) => Err(Failure::HostBus),
            Err(TransferError::Disk) => Err(Failure::Device(ER_UNC)),
        };
        if let Err(failure) = result {
            self.fail(mem, failure);
        }
        self.update_irq();
    }

    fn reset(&mut self) {
        self.clb = 0;
        self.fb = 0;
        self.regs = Regs::reset();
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
