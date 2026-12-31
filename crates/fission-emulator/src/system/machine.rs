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
use crate::system::smp::{SmpCluster, VcpuActivity};
use crate::system::x86::{CpuidProfile, X86Mmu, X86SystemState};

/// Assembled PC machine with standard x86 memory map, devices, and privileged CPU state.
pub struct PcMachine {
    pub bus: SystemBus,
    pub cpu: X86SystemState,
    pub mmu: X86Mmu,
    pub cpuid: CpuidProfile,
    /// Multi-vCPU SMP cluster receiving `INIT`/`SIPI`/`Fixed` IPIs drained from `lapic`.
    pub smp: SmpCluster,
    /// Last `#PF` captured by `read_virt_bytes` / `write_virt_bytes` so
    /// `SystemRunner` can deliver vector 14 to the guest IDT.
    pub last_page_fault: Option<crate::system::x86::PageWalkFault>,
    /// Live architectural `RFLAGS` mirrored from the vCPU before each step
    /// (used for `CR4.SMAP` + `RFLAGS.AC` checks inside `SystemBusRamAdapter`).
    pub current_rflags: u64,
    /// Cumulative simulated CPU cycles ticked across platform devices (`PIT`/`HPET`/`LAPIC`),
    /// shared with `RDTSC`/`RDTSCP`/`IA32_TIME_STAMP_COUNTER` so timer calibration stays coherent.
    pub tsc_cycles: u64,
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
        bus.map_pio(0x1CE, 0x1CF, vga)?;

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
            smp: SmpCluster::new(1),
            last_page_fault: None,
            current_rflags: crate::system::x86::rflags::RESERVED1,
            tsc_cycles: 0,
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

    /// Deliver an x86 MSI/MSI-X message (`addr` in `0xFEE0_0000..0xFEF0_0000`)
    /// directly into the target Local APIC selected by `dest_apic_id`.
    pub fn deliver_msi(&mut self, msi_addr: u64, msi_data: u32) -> bool {
        let Some(target) = MsiTarget::decode(msi_addr, msi_data) else {
            return false;
        };
        self.raise_vector_on_apic(target.dest_apic_id, target.vector)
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
        Ok(id)
    }

    /// Attach a cleanroom xHCI 1.1 USB 3.0 controller at `XHCI_DEFAULT_BASE`.
    pub fn attach_xhci(&mut self, irq_line: u8) -> Result<DeviceId, BusError> {
        let id = self
            .bus
            .register_device(Box::new(XhciController::new(irq_line)));
        self.bus.map_mmio(XHCI_DEFAULT_BASE, XHCI_MMIO_SIZE, id)?;
        Ok(id)
    }

    /// Build a QEMU-`q35`-equivalent modern PC preset ready for Linux/Windows boot:
    /// `fw_cfg` + `AHCI` + `NVMe 1.4` + `VirtIO-blk` + `VirtIO-net` + `xHCI 1.1` +
    /// PCIe ECAM (`0xB000_0000`) with 64-bit MSI caps + ACPI v2 (`HPET` + `DSDT _S5_`)
    /// + UEFI 2.70 `SystemTable`/GOP/BootServices/RuntimeServices.
    pub fn standard_modern(
        ram_bytes: u64,
        cpu_count: u16,
        disk_sectors: u64,
    ) -> Result<(Self, ModernDeviceIds, UefiInstalledEnv, UefiFirmware), BusError> {
        let mut m = Self::new(ram_bytes)?;
        let smp_cpus = cpu_count.clamp(1, 16) as u8;
        m.cpuid.logical_cpus = smp_cpus;
        m.smp = SmpCluster::new(smp_cpus);
        if ram_bytes >= 0xE1000 {
            m.acpi_layout = Some(install_acpi_tables(&mut m.bus, 0xE0000, smp_cpus)?);
        }
        let fw_cfg = m.attach_fw_cfg(FwCfgDevice::new(ram_bytes, cpu_count))?;
        let ahci = m.attach_ahci(Box::new(MemoryDisk::new(disk_sectors)), 10)?;
        let nvme = m.attach_nvme(Box::new(MemoryDisk::new(disk_sectors)), 11)?;
        let virtio_blk =
            m.attach_virtio_blk(0xFEB2_0000, Box::new(MemoryDisk::new(disk_sectors)), 12)?;
        let virtio_net =
            m.attach_virtio_net(0xFEB3_0000, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], 13)?;
        let xhci = m.attach_xhci(14)?;

        // Register PCIe ECAM functions (AHCI 00:02.0, NVMe 00:03.0, xHCI 00:04.0) with 64-bit MSI caps.
        if let Some(pci) = m.bus.device_mut::<PciBus>(m.pci) {
            let mut ahci_cfg =
                crate::system::devices::PciDeviceConfig::new(0x8086, 0x2922, 0x0106_01, 0x00);
            ahci_cfg.set_bar(5, AHCI_DEFAULT_BASE as u32, 0xFFFF_E000);
            ahci_cfg.add_msi_cap(0x40);
            pci.register(0, 2, 0, ahci_cfg);

            let mut nvme_cfg =
                crate::system::devices::PciDeviceConfig::new(0x1B36, 0x0010, 0x0108_02, 0x00);
            nvme_cfg.set_bar(0, NVME_DEFAULT_BASE as u32, 0xFFFF_E000);
            nvme_cfg.add_msi_cap(0x40);
            pci.register(0, 3, 0, nvme_cfg);

            let mut xhci_cfg =
                crate::system::devices::PciDeviceConfig::new(0x1B36, 0x000D, 0x0C03_30, 0x00);
            xhci_cfg.set_bar(0, XHCI_DEFAULT_BASE as u32, 0xFFFF_C000);
            xhci_cfg.add_msi_cap(0x40);
            pci.register(0, 4, 0, xhci_cfg);
        }

        let rsdp = m.acpi_layout.map_or(0, |a| a.rsdp);
        // Reserve 0x10_0000..0x0100_0000 (15 MiB) for real bootmgfw.efi/winload.efi
        // images on >= 32 MiB machines, and expose all remaining sparse RAM to UEFI.
        let heap_base = if ram_bytes >= 0x0200_0000 {
            0x0100_0000
        } else {
            0x0020_0000u64.min(ram_bytes)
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
        let (mut m, ids, uefi_env, uefi_fw) =
            PcMachine::standard_modern(0x80_0000, 2, 128).unwrap();
        let _ = (ids, uefi_fw);
        // ACPI tables + MADT must match requested cpu_count (2) + UEFI SystemTable.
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
        assert_eq!(lapic_entries, 2);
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

        // On >= 32 MiB machines, UEFI heap starts at 16 MiB and spans remaining sparse RAM
        // so real multi-megabyte bootmgfw.efi/winload.efi images never overlap the heap.
        let (mut m64, _ids64, _env64, mut fw64) =
            PcMachine::standard_modern(64 * 1024 * 1024, 2, 128).unwrap();
        let addr = fw64
            .allocate_pages(
                crate::system::boot::EfiAllocateType::AnyPages,
                crate::system::boot::EfiMemoryType::LoaderData,
                4096, // 16 MiB — exceeds the old 4 MiB cap
                0,
            )
            .unwrap();
        assert_eq!(addr, 0x0100_0000);
        let (st, req, _) = fw64.get_memory_map(&mut m64.bus, 0x0200_0000, 256);
        assert_eq!(st, crate::system::boot::EFI_SUCCESS);
        assert!(req >= 2 * crate::system::boot::EFI_MEMORY_DESCRIPTOR_SIZE);
    }

    #[test]
    fn standard_modern_routes_lapic_init_sipi_and_all_ipi_to_smp_cluster() {
        use crate::system::bus::IoDevice;
        use crate::system::smp::VcpuActivity;

        let (mut m, _ids, _env, _fw) = PcMachine::standard_modern(0x80_0000, 4, 128).unwrap();
        assert_eq!(m.smp.cpu_count(), 4);
        assert_eq!(m.smp.vcpus[0].activity, VcpuActivity::Active);
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::WaitForSipi);

        // Enable BSP LAPIC SVR so broadcast Fixed IPIs latch on BSP too.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);

        // INIT AP1 (dest=1, delivery_mode=5).
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x310, 1 << 24);
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, 5 << 8);
        assert_eq!(m.route_pending_ipis(), 1);
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::WaitForSipi);

        // SIPI AP1 to vector 0x08 (Real Mode CS=0x0800, IP=0, physical 0x8000).
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x310, 1 << 24);
        m.bus
            .write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, (6 << 8) | 0x08);
        m.route_irqs();
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::Active);
        assert_eq!(m.smp.vcpus[1].cpu.cs.selector, 0x0800);
        assert_eq!(m.smp.vcpus[1].cpu.cs.base, 0x8000);
        assert_eq!(m.smp.vcpus[1].rip, 0);

        // Enable AP1 LAPIC SVR and broadcast Fixed IPI (shorthand=2, vector=0xFE).
        m.smp.vcpus[1].lapic.mmio_write(0x0F0, 4, 0x1FF);
        m.bus
            .write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, (2 << 18) | 0xFE);
        m.route_irqs();
        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .highest_pending_vector(),
            Some(0xFE)
        );
        assert_eq!(m.smp.vcpus[1].lapic.highest_pending_vector(), Some(0xFE));
    }

    #[test]
    fn ioapic_routes_irq0_iso_to_gsi2_and_targets_ap_by_dest_id() {
        use crate::system::bus::IoDevice;

        let (mut m, _ids, _env, _fw) = PcMachine::standard_modern(0x80_0000, 2, 128).unwrap();
        // Enable BSP and AP1 Local APICs so unmasked IOAPIC deliveries latch.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);
        m.smp.vcpus[1].lapic.mmio_write(0x0F0, 4, 0x1FF);
        m.smp.vcpus[1].activity = VcpuActivity::Halted;

        // Program IOAPIC redirection entry 2 (GSI2): vector 0x42, unmasked, physical dest=APIC 1.
        // Redir entry 2 lives at indirect regs 0x14 (lo) and 0x15 (hi).
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, 0x15);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, 1 << 24);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, 0x14);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, 0x42);

        // Assert legacy IRQ0 (PIT timer) — MADT Type 2 ISO maps IRQ0 -> GSI2.
        m.bus.set_irq_line(0, true);
        m.route_irqs();

        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .highest_pending_vector(),
            None
        );
        assert_eq!(m.smp.vcpus[1].lapic.highest_pending_vector(), Some(0x42));
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::Active);

        // MSI targeting AP1 (addr bits 19:12 = 1 -> 0xFEE0_1000) routes to AP1, not BSP.
        assert!(m.deliver_msi(0xFEE0_1000, 0x56));
        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .highest_pending_vector(),
            None
        );
        assert_eq!(m.smp.vcpus[1].lapic.highest_pending_vector(), Some(0x56));
    }

    #[test]
    fn ap_sends_fixed_ipi_to_bsp_and_cpuid_matches_smp_count() {
        let (mut m, _ids, _env, _fw) = PcMachine::standard_modern(0x80_0000, 32, 128).unwrap();
        assert_eq!(m.smp.cpu_count(), 16);
        assert_eq!(m.cpuid.logical_cpus, 16);

        // Enable BSP LAPIC SVR, then swap in AP1.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);
        m.swap_active_vcpu(1);
        assert_eq!(m.cpuid.initial_apic_id, 1);

        // AP1 sends Fixed IPI vector 0x77 directly to BSP (dest=0).
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x310, 0);
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, 0x77);
        assert_eq!(m.route_pending_ipis(), 1);

        // AP1 sends all-including-self broadcast (shorthand=2, vector=0x78) — must hit AP1 too.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);
        m.bus
            .write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, (2 << 18) | 0x78);
        assert_eq!(m.route_pending_ipis(), 1);
        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .highest_pending_vector(),
            Some(0x78)
        );

        // Swap back to BSP and verify vector 0x78 (highest) arrived on BSP's real LocalApic.
        m.swap_active_vcpu(1);
        assert_eq!(m.cpuid.initial_apic_id, 0);
        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .ack_next_vector(),
            Some(0x78)
        );
        // Send EOI for 0x78 (class 7) so 0x77 (also class 7) becomes eligible.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0B0, 0);
        assert_eq!(
            m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .highest_pending_vector(),
            Some(0x77)
        );

        // AP1 sends NMI IPI (delivery_mode = 4, shorthand = 2) — lands on both AP1 and BSP.
        m.swap_active_vcpu(1);
        m.bus
            .write_phys_u32(LAPIC_DEFAULT_BASE + 0x300, (2 << 18) | (4 << 8));
        assert_eq!(m.route_pending_ipis(), 1);
        assert!(m.poll_pending_nmi());
        m.swap_active_vcpu(1);
        assert!(m.poll_pending_nmi());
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
        let rf = m.current_rflags;
        m.read_virt_bytes(addr, buf, rf)
            .map_err(|fault| anyhow::anyhow!("{fault}"))
    }

    fn write_ram(&self, addr: u64, data: &[u8]) -> anyhow::Result<()> {
        let mut m = self.machine.lock().expect("PcMachine lock poisoned");
        let rf = m.current_rflags;
        m.write_virt_bytes(addr, data, rf)
            .map_err(|fault| anyhow::anyhow!("{fault}"))
    }
}

impl PcMachine {
    fn raise_nmi_on_apic(&mut self, dest: u8) -> bool {
        let active = self.cpuid.initial_apic_id;
        if dest == active {
            let Some(lapic) = self.bus.device_mut::<LocalApic>(self.lapic) else {
                return false;
            };
            lapic.raise_nmi();
            return true;
        }
        let slot_id = if dest == 0 { active } else { dest };
        let Some(vcpu) = self.smp.vcpus.iter_mut().find(|v| v.apic_id == slot_id) else {
            return false;
        };
        vcpu.lapic.raise_nmi();
        if dest == 0 {
            self.smp.vcpus[0].activity = VcpuActivity::Active;
        } else if vcpu.activity == VcpuActivity::Halted {
            vcpu.activity = VcpuActivity::Active;
        }
        true
    }

    fn raise_vector_on_apic(&mut self, dest: u8, vector: u8) -> bool {
        let active = self.cpuid.initial_apic_id;
        if dest == active {
            let Some(lapic) = self.bus.device_mut::<LocalApic>(self.lapic) else {
                return false;
            };
            lapic.raise_vector(vector);
            return true;
        }
        // While an AP (`active != 0`) is swapped in, BSP's LocalApic sits in that AP's slot.
        let slot_id = if dest == 0 { active } else { dest };
        let Some(vcpu) = self.smp.vcpus.iter_mut().find(|v| v.apic_id == slot_id) else {
            return false;
        };
        vcpu.lapic.raise_vector(vector);
        if dest == 0 {
            self.smp.vcpus[0].activity = VcpuActivity::Active;
        } else if vcpu.activity == VcpuActivity::Halted {
            vcpu.activity = VcpuActivity::Active;
        }
        true
    }

    /// Synchronize legacy bus IRQ lines into both Dual 8259A PIC and I/O APIC,
    /// then forward any unmasked I/O APIC deliveries into the target Local APIC.
    pub fn route_irqs(&mut self) {
        let lines = self.bus.irq_lines();
        if let Some(pic) = self.bus.device_mut::<DualPic8259>(self.pic) {
            for irq in 0..16u8 {
                let asserted = (lines & (1u64 << irq)) != 0;
                pic.set_irq(irq, asserted);
            }
        }
        let deliveries = if let Some(ioapic) = self.bus.device_mut::<IoApic>(self.ioapic) {
            for irq in 0..24u8 {
                // Match MADT Type 2 Interrupt Source Override: legacy ISA IRQ0 -> GSI2.
                let asserted = (lines & (1u64 << irq)) != 0 || (irq == 2 && (lines & 1) != 0);
                ioapic.set_irq(irq, asserted);
            }
            ioapic.drain_deliveries()
        } else {
            Vec::new()
        };
        for d in deliveries {
            self.raise_vector_on_apic(d.dest, d.vector);
        }
        let _ = self.route_pending_ipis();
    }

    /// Swap live `(cpu, mmu, lapic, cpuid.initial_apic_id)` with AP `ap_idx`.
    /// Call a second time with the same `ap_idx` to restore the BSP context.
    pub fn swap_active_vcpu(&mut self, ap_idx: usize) {
        if ap_idx == 0 || ap_idx >= self.smp.vcpus.len() {
            return;
        }
        let ap_apic_id = self.smp.vcpus[ap_idx].apic_id;
        let cluster_epoch = self.smp.tlb_epoch();
        std::mem::swap(&mut self.cpu, &mut self.smp.vcpus[ap_idx].cpu);
        std::mem::swap(&mut self.mmu, &mut self.smp.vcpus[ap_idx].mmu);
        if let Some(lapic) = self.bus.device_mut::<LocalApic>(self.lapic) {
            std::mem::swap(lapic, &mut self.smp.vcpus[ap_idx].lapic);
        }
        self.cpuid.initial_apic_id = if self.cpuid.initial_apic_id == 0 {
            self.smp.vcpus[ap_idx].sync_tlb(cluster_epoch);
            ap_apic_id
        } else {
            0
        };
    }

    fn route_one_ipi(&mut self, sender: u8, cmd: crate::system::devices::lapic::IpiCommand) {
        self.smp.deliver_ipi(sender, cmd);
        if !matches!(cmd.delivery_mode, 0 | 4) {
            return;
        }
        let targets_bsp = matches!(cmd.shorthand, 2)
            || (cmd.shorthand == 3 && sender != 0)
            || (cmd.shorthand == 0 && cmd.dest == 0);
        if targets_bsp {
            if cmd.delivery_mode == 4 {
                let _ = self.raise_nmi_on_apic(0);
            } else {
                let _ = self.raise_vector_on_apic(0, cmd.vector);
            }
        }
        if cmd.shorthand == 2 && sender != 0 {
            if cmd.delivery_mode == 4 {
                let _ = self.raise_nmi_on_apic(sender);
            } else {
                let _ = self.raise_vector_on_apic(sender, cmd.vector);
            }
        }
    }

    /// Drain pending IPI commands queued via the active Local APIC ICR writes and
    /// dispatch them into [`Self::smp`]. Also delivers Fixed IPIs targeting BSP
    /// onto BSP's real Local APIC (whether live or parked in the swapped AP slot).
    pub fn route_pending_ipis(&mut self) -> usize {
        let ipis = self
            .bus
            .device_mut::<LocalApic>(self.lapic)
            .map_or_else(Vec::new, LocalApic::drain_ipis);
        let sender = self.cpuid.initial_apic_id;
        let count = ipis.len();
        for cmd in ipis {
            self.route_one_ipi(sender, cmd);
        }
        count
    }

    /// Advance all attached devices by `cycles` and route resulting IRQs.
    pub fn tick_and_route(&mut self, cycles: u64) {
        self.tsc_cycles = self.tsc_cycles.wrapping_add(cycles);
        self.bus.tick(cycles);
        self.route_irqs();
    }

    /// Consume a pending NMI on the active Local APIC (ignores IF/TPR/SVR).
    pub fn poll_pending_nmi(&mut self) -> bool {
        self.bus
            .device_mut::<LocalApic>(self.lapic)
            .is_some_and(LocalApic::take_nmi)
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

    /// Read bytes from guest linear memory through `X86Mmu` -> `SystemBus`.
    /// Coalesces aligned scalar accesses (1/2/4/8 B) within a page so MMIO
    /// registers see exact-width bus transactions. Sets `cpu.cr2` on `#PF`.
    pub fn read_virt_bytes(
        &mut self,
        linear_addr: u64,
        buf: &mut [u8],
        current_rflags: u64,
    ) -> Result<(), crate::system::x86::PageWalkFault> {
        use crate::system::x86::AccessType;
        let mut off = 0usize;
        while off < buf.len() {
            let va = linear_addr.wrapping_add(off as u64);
            let tr = match self.mmu.translate(
                &self.cpu,
                &mut self.bus,
                va,
                AccessType::Read,
                current_rflags,
            ) {
                Ok(t) => t,
                Err(fault) => {
                    self.cpu.cr2 = fault.linear_addr;
                    self.last_page_fault = Some(fault);
                    return Err(fault);
                }
            };
            let rem_in_page = (4096 - (va & 0x0FFF)) as usize;
            let rem = (buf.len() - off).min(rem_in_page);
            let chunk = match rem {
                n if n >= 8 => 8,
                n if n >= 4 => 4,
                n if n >= 2 => 2,
                _ => 1,
            };
            let val = self.bus.read_phys(tr.phys_addr, chunk as u8).to_le_bytes();
            buf[off..off + chunk].copy_from_slice(&val[..chunk]);
            off += chunk;
        }
        Ok(())
    }

    /// Write bytes to guest linear memory through `X86Mmu` -> `SystemBus`.
    /// Coalesces aligned scalar accesses (1/2/4/8 B) within a page so MMIO
    /// registers see exact-width bus transactions. Sets `cpu.cr2` on `#PF`.
    pub fn write_virt_bytes(
        &mut self,
        linear_addr: u64,
        data: &[u8],
        current_rflags: u64,
    ) -> Result<(), crate::system::x86::PageWalkFault> {
        use crate::system::x86::AccessType;
        let mut off = 0usize;
        while off < data.len() {
            let va = linear_addr.wrapping_add(off as u64);
            let tr = match self.mmu.translate(
                &self.cpu,
                &mut self.bus,
                va,
                AccessType::Write,
                current_rflags,
            ) {
                Ok(t) => t,
                Err(fault) => {
                    self.cpu.cr2 = fault.linear_addr;
                    self.last_page_fault = Some(fault);
                    return Err(fault);
                }
            };
            let rem_in_page = (4096 - (va & 0x0FFF)) as usize;
            let rem = (data.len() - off).min(rem_in_page);
            let chunk = match rem {
                n if n >= 8 => 8,
                n if n >= 4 => 4,
                n if n >= 2 => 2,
                _ => 1,
            };
            let mut raw = [0u8; 8];
            raw[..chunk].copy_from_slice(&data[off..off + chunk]);
            self.bus
                .write_phys(tr.phys_addr, chunk as u8, u64::from_le_bytes(raw));
            off += chunk;
        }
        Ok(())
    }
}
