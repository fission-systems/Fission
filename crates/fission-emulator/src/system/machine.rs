//! Standard PC/AT + APIC/ACPI machine preset wiring bus, CPU state, MMU, and devices.

use crate::system::boot::{GopMode, UefiFirmware, UefiInstalledEnv, install_uefi_dispatch_env};
use crate::system::bus::{BusError, DeviceId, SystemBus};
use crate::system::devices::{
    ACPI_PM_TIMER_PORT, ACPI_PM1A_CNT_PORT, ACPI_RESET_PORT, AHCI_DEFAULT_BASE, AHCI_MMIO_SIZE,
    ATA_PRIMARY_BASE, ATA_PRIMARY_CTRL, AcpiLayout, AcpiPmDevice, AhciController, AtaController,
    BlockBackend, CmosRtc, DualPic8259, FW_CFG_DATA, FW_CFG_SELECTOR, FwCfgDevice, Hpet,
    IOAPIC_DEFAULT_BASE, IOAPIC_MMIO_SIZE, IoApic, LAPIC_DEFAULT_BASE, LAPIC_MMIO_SIZE, LocalApic,
    MemoryDisk, MsiTarget, NVME_DEFAULT_BASE, NVME_MMIO_SIZE, NvmeController, PCIE_ECAM_BASE,
    PCIE_ECAM_SIZE, PciBus, Pit8254, Ps2Controller, Uart16550, VGA_TEXT_BASE, VGA_TEXT_SIZE,
    VgaDevice, VirtioBlk, VirtioNet, XHCI_DEFAULT_BASE, XHCI_MMIO_SIZE, XhciController,
    install_acpi_tables,
};
use crate::system::x86::linear::{AccessJournal, LinearMemory};
use crate::system::x86::{AccessType, CpuidProfile, MemFault, Privilege, X86Mmu, X86SystemState};

/// Assembled PC machine with standard x86 memory map, devices, and privileged CPU state.
pub struct PcMachine {
    pub bus: SystemBus,
    pub cpu: X86SystemState,
    pub mmu: X86Mmu,
    pub cpuid: CpuidProfile,
    /// The first access of the current instruction that did not go through,
    /// for `SystemRunner` to turn into the guest's exception.
    pub(crate) pending_fault: Option<MemFault>,
    /// What the current instruction wrote so far.
    pub(crate) journal: AccessJournal,
    /// `RFLAGS` as the memory accesses of the current instruction see them;
    /// only `AC` matters to them, for `CR4.SMAP`.
    pub(crate) current_rflags: u64,
    /// Whether the current instruction writes the memory it reads, whose read
    /// a processor then checks as a write.
    pub(crate) reads_to_write: bool,
    /// Nanoseconds since the machine was built, all clocks being 1 GHz.
    elapsed: u64,
    pub acpi_layout: Option<AcpiLayout>,
    pub com1: DeviceId,
    pub pic: DeviceId,
    pub pit: DeviceId,
    pub rtc: DeviceId,
    pub ps2: DeviceId,
    pub pci: DeviceId,
    pub lapic: DeviceId,
    pub ioapic: DeviceId,
    pub hpet: DeviceId,
    pub acpi_pm: DeviceId,
    pub vga: DeviceId,
    pub ata: DeviceId,
}

impl PcMachine {
    /// Build a standard PC machine with `ram_bytes` of low sparse physical RAM
    /// (split cleanly around the VGA text window `0xB8000..0xC0000`).
    pub fn new(ram_bytes: u64) -> Result<Self, BusError> {
        let mut bus = SystemBus::new();

        // Low RAM below VGA window, and main RAM above 0xC0000.
        bus.map_ram(0x0000_0000, VGA_TEXT_BASE)?;
        let above_vga = 0x000C_0000u64;
        if ram_bytes > above_vga {
            bus.map_ram(above_vga, ram_bytes - above_vga)?;
        }

        // Core legacy devices.
        let com1 = bus.register_device(Box::new(Uart16550::com1()));
        bus.map_pio(0x3F8, 0x3FF, com1)?;

        let pic = bus.register_device(Box::new(DualPic8259::new()));
        bus.map_pio(0x20, 0x21, pic)?;
        bus.map_pio(0xA0, 0xA1, pic)?;
        bus.map_pio(0x4D0, 0x4D1, pic)?;

        let pit = bus.register_device(Box::new(Pit8254::new()));
        bus.map_pio(0x40, 0x43, pit)?;
        bus.map_pio(0x61, 0x61, pit)?;

        let rtc = bus.register_device(Box::new(CmosRtc::new(ram_bytes)));
        bus.map_pio(0x70, 0x71, rtc)?;

        let ps2 = bus.register_device(Box::new(Ps2Controller::new()));
        bus.map_pio(0x60, 0x60, ps2)?;
        bus.map_pio(0x64, 0x64, ps2)?;
        bus.map_pio(0x92, 0x92, ps2)?;

        let pci = bus.register_device(Box::new(PciBus::new()));
        // 0xCF9 is the chipset/ACPI reset control register, so map 0xCF8 and 0xCFC..=0xCFF distinctly.
        bus.map_pio(0xCF8, 0xCF8, pci)?;
        bus.map_pio(0xCFC, 0xCFF, pci)?;
        // PCIe ECAM MMCONFIG matching ACPI MCFG base `0xB000_0000`.
        bus.map_mmio(PCIE_ECAM_BASE, PCIE_ECAM_SIZE, pci)?;

        // Modern APIC / HPET / ACPI platform.
        let lapic = bus.register_device(Box::new(LocalApic::new(0)));
        bus.map_mmio(LAPIC_DEFAULT_BASE, LAPIC_MMIO_SIZE, lapic)?;

        let ioapic = bus.register_device(Box::new(IoApic::new(0)));
        bus.map_mmio(IOAPIC_DEFAULT_BASE, IOAPIC_MMIO_SIZE, ioapic)?;

        let hpet = bus.register_device(Box::new(Hpet::new()));
        bus.map_mmio(0xFED0_0000, 0x400, hpet)?;

        let acpi_pm = bus.register_device(Box::new(AcpiPmDevice::new()));
        bus.map_pio(ACPI_PM1A_CNT_PORT, ACPI_PM1A_CNT_PORT + 1, acpi_pm)?;
        bus.map_pio(ACPI_PM_TIMER_PORT, ACPI_PM_TIMER_PORT + 3, acpi_pm)?;
        bus.map_pio(ACPI_RESET_PORT, ACPI_RESET_PORT, acpi_pm)?;

        // Console & storage.
        let vga = bus.register_device(Box::new(VgaDevice::new()));
        bus.map_mmio(VGA_TEXT_BASE, VGA_TEXT_SIZE as u64, vga)?;
        bus.map_pio(0x3D4, 0x3D5, vga)?;

        let ata = bus.register_device(Box::new(AtaController::primary(Box::new(MemoryDisk::new(
            64,
        )))));
        bus.map_pio(ATA_PRIMARY_BASE, ATA_PRIMARY_BASE + 7, ata)?;
        bus.map_pio(ATA_PRIMARY_CTRL, ATA_PRIMARY_CTRL, ata)?;

        let acpi_layout = if ram_bytes >= 0xE1000 {
            Some(install_acpi_tables(&mut bus, 0xE0000, 1)?)
        } else {
            None
        };

        Ok(Self {
            bus,
            cpu: X86SystemState::long_mode_flat(0),
            mmu: X86Mmu::new(),
            cpuid: CpuidProfile::default(),
            pending_fault: None,
            journal: AccessJournal::default(),
            current_rflags: 0,
            reads_to_write: false,
            elapsed: 0,
            acpi_layout,
            com1,
            pic,
            pit,
            rtc,
            ps2,
            pci,
            lapic,
            ioapic,
            hpet,
            acpi_pm,
            vga,
            ata,
        })
    }

    /// Snapshot of bytes transmitted over COM1.
    pub fn serial_output(&self) -> &[u8] {
        self.bus
            .device::<Uart16550>(self.com1)
            .map_or(&[], Uart16550::output)
    }

    /// Snapshot of the 80×25 VGA text console lines.
    pub fn vga_lines(&self) -> Vec<String> {
        self.bus
            .device::<VgaDevice>(self.vga)
            .map_or_else(Vec::new, VgaDevice::text_lines)
    }

    /// Inject an x86 MSI message (`addr` in `0xFEE0_0000..0xFEF0_0000`) into the
    /// Local APIC, on behalf of the host: no device of this machine sends any.
    /// Returns whether the message is valid and addressed to this Local APIC,
    /// which still ignores it while software-disabled.
    pub fn deliver_msi(&mut self, msi_addr: u64, msi_data: u32) -> bool {
        let Some(target) = MsiTarget::decode(msi_addr, msi_data) else {
            return false;
        };
        let Some(lapic) = self.bus.device_mut::<LocalApic>(self.lapic) else {
            return false;
        };
        let addressed = lapic.is_destination(message_destination(target.dest_apic_id), false);
        if addressed {
            lapic.accept(target.vector, target.level_triggered);
        }
        addressed
    }

    /// Set the PIC input of `irq_line` to level-triggered (ELCR), as firmware
    /// does for a line that a PCI function drives. The fixed ISA lines (0..=2,
    /// 8 and 13) stay edge-triggered.
    fn set_level_triggered(&mut self, irq_line: u8) {
        if irq_line < 16 {
            let port = 0x4D0 + u16::from(irq_line >> 3);
            let elcr = self.bus.read_pio(port, 1);
            self.bus.write_pio(port, 1, elcr | (1 << (irq_line & 7)));
        }
    }

    /// Attach a firmware configuration (`fw_cfg`) device on PIO `0x510..=0x511`.
    pub fn attach_fw_cfg(&mut self, fw_cfg: FwCfgDevice) -> Result<DeviceId, BusError> {
        let id = self.bus.register_device(Box::new(fw_cfg));
        self.bus.map_pio(FW_CFG_SELECTOR, FW_CFG_SELECTOR, id)?;
        self.bus.map_pio(FW_CFG_DATA, FW_CFG_DATA, id)?;
        Ok(id)
    }

    /// Attach an AHCI / SATA HBA controller at `AHCI_DEFAULT_BASE`.
    pub fn attach_ahci(
        &mut self,
        disk: Box<dyn BlockBackend>,
        irq_line: u8,
    ) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(AhciController::new(disk, irq_line)));
        self.bus.map_mmio(AHCI_DEFAULT_BASE, AHCI_MMIO_SIZE, id)?;
        self.set_level_triggered(irq_line);
        Ok(id)
    }

    /// Attach an NVMe 1.4 MMIO controller at `NVME_DEFAULT_BASE`.
    pub fn attach_nvme(
        &mut self,
        disk: Box<dyn BlockBackend>,
        irq_line: u8,
    ) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(NvmeController::new(disk, irq_line)));
        self.bus.map_mmio(NVME_DEFAULT_BASE, NVME_MMIO_SIZE, id)?;
        self.set_level_triggered(irq_line);
        Ok(id)
    }

    /// Attach a VirtIO-blk MMIO device (`0x1000` bytes).
    pub fn attach_virtio_blk(
        &mut self,
        mmio_base: u64,
        disk: Box<dyn BlockBackend>,
        irq_line: u8,
    ) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(VirtioBlk::new(disk, irq_line)));
        self.bus.map_mmio(mmio_base, 0x1000, id)?;
        self.set_level_triggered(irq_line);
        Ok(id)
    }

    /// Attach a VirtIO-net MMIO device (`0x1000` bytes).
    pub fn attach_virtio_net(
        &mut self,
        mmio_base: u64,
        mac: [u8; 6],
        irq_line: u8,
    ) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(VirtioNet::new(mac, irq_line)));
        self.bus.map_mmio(mmio_base, 0x1000, id)?;
        self.set_level_triggered(irq_line);
        Ok(id)
    }

    /// Attach a cleanroom xHCI 1.1 controller with no USB devices at `XHCI_DEFAULT_BASE`.
    pub fn attach_xhci(&mut self, irq_line: u8) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(XhciController::new(irq_line)));
        self.bus.map_mmio(XHCI_DEFAULT_BASE, XHCI_MMIO_SIZE, id)?;
        self.set_level_triggered(irq_line);
        Ok(id)
    }

    /// Build a PC with AHCI, NVMe 1.4, VirtIO-blk, VirtIO-net, xHCI 1.1,
    /// `fw_cfg`, PCIe ECAM (`0xB000_0000`), ACPI v2 tables and the part of
    /// UEFI 2.70 that [`crate::system::boot`] describes, on top of the devices
    /// of [`Self::new`]. The firmware owns all RAM. It allocates from what is
    /// above 16 MiB, so that a boot manager of several megabytes fits below, or
    /// above 2 MiB on a machine with less than 32 MiB.
    ///
    /// No operating system has been booted on it. What a driver will miss:
    /// interrupts are delivered on lines only (no MSI), the ACPI namespace has
    /// no PCI routing (`_PRT`), the USB ports are empty, and the RTC stands
    /// still. Each device module lists its own limits.
    ///
    /// One processor: no other one would ever start.
    pub fn standard_modern(
        ram_bytes: u64,
        disk_sectors: u64,
    ) -> Result<(Self, ModernDeviceIds, UefiInstalledEnv, UefiFirmware), BusError> {
        let mut m = Self::new(ram_bytes)?;
        let fw_cfg = m.attach_fw_cfg(FwCfgDevice::new(ram_bytes, 1))?;
        let ahci = m.attach_ahci(Box::new(MemoryDisk::new(disk_sectors)), 10)?;
        let nvme = m.attach_nvme(Box::new(MemoryDisk::new(disk_sectors)), 11)?;
        let virtio_blk =
            m.attach_virtio_blk(0xFEB2_0000, Box::new(MemoryDisk::new(disk_sectors)), 12)?;
        let virtio_net =
            m.attach_virtio_net(0xFEB3_0000, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], 15)?;
        // IRQ14 belongs to the ATA controller.
        let xhci = m.attach_xhci(5)?;

        // PCIe ECAM functions AHCI 00:02.0, NVMe 00:03.0 and xHCI 00:04.0, on INTA#.
        if let Some(pci) = m.bus.device_mut::<PciBus>(m.pci) {
            let mut ahci_cfg =
                crate::system::devices::PciDeviceConfig::new(0x8086, 0x2922, 0x0106_01, 0x00);
            ahci_cfg.set_bar(5, AHCI_DEFAULT_BASE as u32, 0xFFFF_E000);
            ahci_cfg.set_irq(10, 1);
            pci.register(0, 2, 0, ahci_cfg);

            let mut nvme_cfg =
                crate::system::devices::PciDeviceConfig::new(0x1B36, 0x0010, 0x0108_02, 0x00);
            nvme_cfg.set_bar(0, NVME_DEFAULT_BASE as u32, 0xFFFF_E000);
            nvme_cfg.set_irq(11, 1);
            pci.register(0, 3, 0, nvme_cfg);

            let mut xhci_cfg =
                crate::system::devices::PciDeviceConfig::new(0x1B36, 0x000D, 0x0C03_30, 0x00);
            xhci_cfg.set_bar(0, XHCI_DEFAULT_BASE as u32, 0xFFFF_C000);
            xhci_cfg.set_irq(5, 1);
            pci.register(0, 4, 0, xhci_cfg);
        }

        let rsdp = m.acpi_layout.map_or(0, |a| a.rsdp);
        let heap_base = if ram_bytes >= 32 << 20 {
            16 << 20
        } else {
            0x20_0000u64.min(ram_bytes)
        };
        let heap_size = ram_bytes.saturating_sub(heap_base);
        let (uefi_env, uefi_fw) = install_uefi_dispatch_env(
            &mut m.bus,
            0xE1000,
            rsdp,
            heap_base,
            heap_size,
            GopMode::default_1024x768(0xE000_0000),
        )?;

        Ok((
            m,
            ModernDeviceIds {
                fw_cfg,
                ahci,
                nvme,
                virtio_blk,
                virtio_net,
                xhci,
            },
            uefi_env,
            uefi_fw,
        ))
    }
}

/// Device handles returned by [`PcMachine::standard_modern`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModernDeviceIds {
    pub fw_cfg: DeviceId,
    pub ahci: DeviceId,
    pub nvme: DeviceId,
    pub virtio_blk: DeviceId,
    pub virtio_net: DeviceId,
    pub xhci: DeviceId,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_modern_preset_wires_all_devices_without_overlap() {
        let (mut m, ids, uefi_env, uefi_fw) = PcMachine::standard_modern(0x80_0000, 128).unwrap();
        let _ = (ids, uefi_fw);
        // ACPI tables (the MADT lists the one processor) + UEFI SystemTable.
        let acpi = m.acpi_layout.expect("ACPI layout present");
        let madt_len = m.bus.read_phys_u32(acpi.madt + 4) as usize;
        let mut madt = vec![0u8; madt_len];
        m.bus.read_phys_bytes(acpi.madt, &mut madt).unwrap();
        let mut off = 44usize;
        let mut lapic_entries = 0u16;
        while off + 2 <= madt.len() {
            let ty = madt[off];
            let elen = madt[off + 1] as usize;
            if elen == 0 {
                break;
            }
            if ty == 0 {
                lapic_entries += 1;
            }
            off += elen;
        }
        assert_eq!(lapic_entries, 1);
        assert_eq!(
            m.bus.read_phys_u64(uefi_env.system_table),
            crate::system::boot::EFI_SYSTEM_TABLE_SIG
        );
        // Storage, USB, and ECAM PCIe functions all respond cleanly.
        assert_eq!(m.bus.read_phys_u32(AHCI_DEFAULT_BASE + 0x10), 0x0001_0301);
        assert_eq!(m.bus.read_phys_u32(NVME_DEFAULT_BASE + 0x08), 0x0001_0400);
        assert_eq!(m.bus.read_phys_u32(XHCI_DEFAULT_BASE), 0x0110_0020);
        // PCIe ECAM IDs: AHCI 00:02.0, NVMe 00:03.0, xHCI 00:04.0.
        assert_eq!(m.bus.read_phys_u32(PCIE_ECAM_BASE + (2 << 15)), 0x2922_8086);
        assert_eq!(m.bus.read_phys_u32(PCIE_ECAM_BASE + (3 << 15)), 0x0010_1B36);
        assert_eq!(m.bus.read_phys_u32(PCIE_ECAM_BASE + (4 << 15)), 0x000D_1B36);
        // MSI delivery is ignored while LAPIC is software-disabled, then routes once SVR enables it.
        assert!(m.deliver_msi(0xFEE0_0000, 0x45));
        {
            let lapic = m.bus.device_mut::<LocalApic>(m.lapic).unwrap();
            assert_eq!(lapic.highest_pending_vector(), None);
        }
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);
        assert!(m.deliver_msi(0xFEE0_0000, 0x45));
        let lapic = m.bus.device_mut::<LocalApic>(m.lapic).unwrap();
        assert_eq!(lapic.highest_pending_vector(), Some(0x45));
    }

    #[test]
    fn a_large_machine_allocates_above_16_mib() {
        use crate::system::boot::{EFI_SUCCESS, UefiServiceId, dispatch_uefi_call};
        for (ram_bytes, first) in [(64 << 20, 0x0100_0000), (16 << 20, 0x0020_0000)] {
            let (mut m, _ids, _env, mut fw) = PcMachine::standard_modern(ram_bytes, 64).unwrap();
            m.cpu.cr0 &= !crate::system::x86::cr0::PG;
            // AllocateAnyPages, EfiLoaderData, 2 MiB.
            let (service, address) = (UefiServiceId::BsAllocatePages, 0x8_0000);
            let args = [0, 2, 512, address];
            let status = dispatch_uefi_call(&mut fw, &mut m, service, args, 0x9_0000);
            assert_eq!(status, Ok(EFI_SUCCESS));
            assert_eq!(m.bus.read_phys_u64(address), first);
        }
    }

    #[test]
    fn ram_that_does_not_fit_the_address_map_is_refused() {
        // The ECAM window starts at 0xB000_0000, and the tables need 1 MiB.
        assert!(PcMachine::standard_modern(0xB000_0000, 64).is_ok());
        assert!(PcMachine::standard_modern(0xB000_1000, 64).is_err());
        assert!(PcMachine::standard_modern(0x1000, 64).is_err());
    }
}

/// I/O APIC inputs driven by bus IRQ `lines`: identity for GSI 0..24, except
/// that the MADT override moves IRQ0 to GSI2, the 8259A cascade input, which no
/// device drives.
fn ioapic_inputs(lines: u64) -> u32 {
    let gsis = lines as u32 & 0x00FF_FFFF;
    (gsis & !0b101) | ((gsis & 1) << 2)
}

/// Widen the 8-bit physical destination of an I/O APIC or MSI message, where 0xFF is
/// the physical broadcast even when the Local APIC is in x2APIC mode.
fn message_destination(dest: u8) -> u32 {
    match dest {
        0xFF => u32::MAX,
        id => u32::from(id),
    }
}

/// Adapter implementing [`crate::pcode::state::SystemRamAccess`] over a shared
/// [`PcMachine`] so `Emulator` p-code `LOAD`/`STORE` instructions flow directly
/// through `X86Mmu` → `SystemBus` (RAM, ROM, LAPIC, IOAPIC, HPET, VGA MMIO).
pub struct SystemBusRamAdapter {
    machine: std::sync::Arc<std::sync::Mutex<PcMachine>>,
}

impl SystemBusRamAdapter {
    pub fn new(machine: std::sync::Arc<std::sync::Mutex<PcMachine>>) -> Self {
        Self { machine }
    }
}

impl crate::pcode::state::SystemRamAccess for SystemBusRamAdapter {
    fn read_ram(&self, addr: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        let mut m = self.machine.lock().expect("PcMachine lock poisoned");
        let (rflags, to_write) = (m.current_rflags, m.reads_to_write);
        let mut memory = m.linear_memory(rflags);
        let checked = if to_write {
            memory.probe(addr, buf.len(), AccessType::Write)
        } else {
            Ok(())
        };
        checked
            .and_then(|()| memory.read(addr, buf, AccessType::Read))
            .map_err(|fault| {
                m.pending_fault.get_or_insert(fault);
                fault.into()
            })
    }

    fn write_ram(&self, addr: u64, data: &[u8]) -> anyhow::Result<()> {
        let mut guard = self.machine.lock().expect("PcMachine lock poisoned");
        let m = &mut *guard;
        let mut memory = LinearMemory {
            cpu: &m.cpu,
            mmu: &mut m.mmu,
            bus: &mut m.bus,
            privilege: Privilege::of_level(m.cpu.cpl()),
            rflags: m.current_rflags,
        };
        memory
            .write(addr, data, Some(&mut m.journal))
            .map_err(|fault| {
                m.pending_fault.get_or_insert(fault);
                fault.into()
            })
    }
}

impl PcMachine {
    /// Present the bus IRQ lines to the 8259A pair and the I/O APIC, and pass
    /// messages between the I/O APIC and the Local APIC.
    ///
    /// The 8259A output reaches the processor directly, not through LINT0, so
    /// a guest that uses the I/O APIC has to mask the 8259A, as they all do.
    pub fn route_irqs(&mut self) {
        let lines = self.bus.irq_lines();
        let rises = self.bus.take_irq_rises();
        if let Some(pic) = self.bus.device_mut::<DualPic8259>(self.pic) {
            pic.update_inputs(lines as u16, rises as u16);
        }
        while let Some(vector) = self
            .bus
            .device_mut::<LocalApic>(self.lapic)
            .and_then(LocalApic::take_level_eoi)
        {
            if let Some(ioapic) = self.bus.device_mut::<IoApic>(self.ioapic) {
                ioapic.eoi(vector);
            }
        }
        let messages = self
            .bus
            .device::<IoApic>(self.ioapic)
            .map_or_else(Vec::new, |ioapic| {
                ioapic.deliveries(ioapic_inputs(lines), ioapic_inputs(rises))
            });
        for message in messages {
            let destination = if message.logical_dest {
                u32::from(message.dest)
            } else {
                message_destination(message.dest)
            };
            let accepted = self
                .bus
                .device_mut::<LocalApic>(self.lapic)
                .is_some_and(|lapic| {
                    lapic.is_destination(destination, message.logical_dest)
                        && lapic.accept(message.vector, message.level_triggered)
                });
            if accepted
                && message.level_triggered
                && let Some(ioapic) = self.bus.device_mut::<IoApic>(self.ioapic)
            {
                ioapic.accept_level(message.pin);
            }
        }
    }

    /// What the guest last asked of a device that the machine does not model.
    pub(crate) fn refused_request(&self) -> Option<&'static str> {
        let lapic = self.bus.device::<LocalApic>(self.lapic);
        let rtc = self.bus.device::<CmosRtc>(self.rtc);
        lapic
            .and_then(LocalApic::refused)
            .or_else(|| rtc.and_then(CmosRtc::refused))
    }

    /// Advance all attached devices by `cycles` and route resulting IRQs.
    pub fn tick_and_route(&mut self, cycles: u64) {
        self.elapsed = self.elapsed.saturating_add(cycles);
        let replaced = self
            .bus
            .device::<Hpet>(self.hpet)
            .is_some_and(Hpet::replaces_legacy_timers);
        if let Some(pit) = self.bus.device_mut::<Pit8254>(self.pit) {
            pit.set_irq0_connected(!replaced);
        }
        self.bus.tick(cycles);
        self.route_irqs();
    }

    /// The machine time that has passed, in nanoseconds.
    pub(crate) fn elapsed(&self) -> u64 {
        self.elapsed
    }

    /// Acknowledge and return the highest-priority pending interrupt vector
    /// from the Local APIC (if enabled) or cascaded 8259A PIC.
    pub fn poll_next_interrupt(&mut self) -> Option<u8> {
        if let Some(vec) = self
            .bus
            .device_mut::<LocalApic>(self.lapic)
            .and_then(LocalApic::ack_next_vector)
        {
            return Some(vec);
        }
        self.bus
            .device_mut::<DualPic8259>(self.pic)
            .and_then(DualPic8259::ack_next_vector)
    }

    /// Whether [`Self::poll_next_interrupt`] would return a vector.
    #[cfg(feature = "jit")]
    pub(crate) fn interrupt_pending(&self) -> bool {
        self.bus
            .device::<LocalApic>(self.lapic)
            .is_some_and(|lapic| lapic.highest_pending_vector().is_some())
            || self
                .bus
                .device::<DualPic8259>(self.pic)
                .is_some_and(DualPic8259::has_pending)
    }

    /// Guest memory as an instruction at the current privilege level sees it.
    pub(crate) fn linear_memory(&mut self, current_rflags: u64) -> LinearMemory<'_> {
        LinearMemory {
            cpu: &self.cpu,
            mmu: &mut self.mmu,
            bus: &mut self.bus,
            privilege: Privilege::of_level(self.cpu.cpl()),
            rflags: current_rflags,
        }
    }

    /// Read guest linear memory through `X86Mmu` -> `SystemBus`, as an
    /// instruction would. No byte is read when any of them cannot be; a device
    /// sees accesses of 8, 4, 2 and 1 bytes. Raises nothing in the guest.
    pub fn read_virt_bytes(
        &mut self,
        linear_addr: u64,
        buf: &mut [u8],
        current_rflags: u64,
    ) -> Result<(), MemFault> {
        self.linear_memory(current_rflags)
            .read(linear_addr, buf, AccessType::Read)
    }

    /// Write guest linear memory; see [`Self::read_virt_bytes`].
    pub fn write_virt_bytes(
        &mut self,
        linear_addr: u64,
        data: &[u8],
        current_rflags: u64,
    ) -> Result<(), MemFault> {
        self.linear_memory(current_rflags)
            .write(linear_addr, data, None)
    }
}
