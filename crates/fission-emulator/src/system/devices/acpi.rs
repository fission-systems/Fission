//! Cleanroom ACPI v2 table generator (RSDP, RSDT, XSDT, FADT, MADT, MCFG, HPET, DSDT) and PM timer.
//!
//! The namespace holds only `_S5_`. There is no PM1 event block, no FACS and no
//! PCI host bridge object with `_PRT`, so an ACPI operating system finds the PM
//! timer, the reset register, soft-off, the APICs, the HPET and ECAM here, and
//! nothing else: SCI events are never raised, and PCI interrupt routing has to
//! come from the Interrupt Line registers.

use std::any::Any;

use crate::system::bus::{BusError, IoDevice, SystemBus};
use crate::system::devices::hpet::HPET_BLOCK_ID;
use crate::system::devices::ioapic::IOAPIC_DEFAULT_BASE;
use crate::system::devices::lapic::LAPIC_DEFAULT_BASE;

pub const ACPI_PM_TIMER_PORT: u16 = 0x608;
pub const ACPI_PM1A_CNT_PORT: u16 = 0x604;
pub const ACPI_RESET_PORT: u16 = 0xCF9;

/// The rate of the power management timer (ACPI 6.5, 4.8.2.1), and that of the
/// cycles it is derived from.
const PM_TIMER_HZ: u64 = 3_579_545;
const CYCLES_PER_SECOND: u64 = 1_000_000_000;

/// Guest physical addresses where generated ACPI tables were written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiLayout {
    pub rsdp: u64,
    pub rsdt: u64,
    pub xsdt: u64,
    pub fadt: u64,
    pub madt: u64,
    pub mcfg: u64,
    pub hpet: u64,
    pub dsdt: u64,
}

fn acpi_checksum(bytes: &[u8]) -> u8 {
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

fn write_header(buf: &mut [u8], sig: &[u8; 4], rev: u8, oem_table_id: &[u8; 8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[8] = rev;
    buf[9] = 0; // checksum filled last
    buf[10..16].copy_from_slice(b"FISSIO");
    buf[16..24].copy_from_slice(oem_table_id);
    buf[24..28].copy_from_slice(&1u32.to_le_bytes()); // OEM revision
    buf[28..32].copy_from_slice(b"FISS");
    buf[32..36].copy_from_slice(&1u32.to_le_bytes()); // creator revision
}

fn finalize_table(buf: &mut [u8]) {
    buf[9] = 0;
    buf[9] = acpi_checksum(buf);
}

/// Write minimal valid ACPI v2 tables into `bus` starting at `base_phys` (e.g. `0xE0000`).
///
/// The MADT comes last because its length grows with `cpu_count`; with 255
/// CPUs the tables end below `base_phys + 0xB00`.
pub fn install_acpi_tables(
    bus: &mut SystemBus,
    base_phys: u64,
    cpu_count: u8,
) -> Result<AcpiLayout, BusError> {
    let rsdp_addr = base_phys;
    let rsdt_addr = base_phys + 0x0040;
    let xsdt_addr = base_phys + 0x0080;
    let fadt_addr = base_phys + 0x0100;
    let mcfg_addr = base_phys + 0x0200;
    let hpet_addr = base_phys + 0x0240;
    let dsdt_addr = base_phys + 0x0280;
    let madt_addr = base_phys + 0x02C0;

    // DSDT (36-byte header + minimal AML `Name(_S5_, Package(4){0,0,0,0})`).
    let mut dsdt = Vec::with_capacity(48);
    dsdt.extend_from_slice(&[0u8; 36]);
    dsdt.extend_from_slice(&[
        0x08, b'_', b'S', b'5', b'_', // NameOp "_S5_"
        0x12, 0x06, 0x04, // PackageOp, PkgLength=6, NumElements=4
        0x00, 0x00, 0x00, 0x00, // SLP_TYPa=0, SLP_TYPb=0, reserved=0, 0
    ]);
    write_header(&mut dsdt, b"DSDT", 2, b"FISSDSDT");
    finalize_table(&mut dsdt);

    // HPET table (56 bytes per IA-PC HPET Spec 1.0a §3.2.4, base `0xFED0_0000`).
    let mut hpet = vec![0u8; 56];
    hpet[36..40].copy_from_slice(&HPET_BLOCK_ID.to_le_bytes()); // Event Timer Block ID
    hpet[40] = 0; // System Memory
    hpet[41] = 64; // Register bit width
    hpet[43] = 4; // QWORD access
    hpet[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
    hpet[53..55].copy_from_slice(&0x0080u16.to_le_bytes()); // Minimum clock tick
    write_header(&mut hpet, b"HPET", 1, b"FISSHPET");
    finalize_table(&mut hpet);

    // FADT (revision 4, 244 bytes).
    let mut fadt = vec![0u8; 244];
    write_header(&mut fadt, b"FACP", 4, b"FISSFACP");
    // DSDT (32-bit at offset 40) and X_DSDT (64-bit at offset 140).
    fadt[40..44].copy_from_slice(&(dsdt_addr as u32).to_le_bytes());
    fadt[140..148].copy_from_slice(&dsdt_addr.to_le_bytes());
    // SCI_INT = 9
    fadt[46..48].copy_from_slice(&9u16.to_le_bytes());
    // PM1a_CNT_BLK = 0x604 (len 2)
    fadt[64..68].copy_from_slice(&u32::from(ACPI_PM1A_CNT_PORT).to_le_bytes());
    fadt[89] = 2;
    // PM_TMR_BLK = 0x608 (len 4)
    fadt[76..80].copy_from_slice(&u32::from(ACPI_PM_TIMER_PORT).to_le_bytes());
    fadt[91] = 4;
    // CENTURY: the CMOS register that `CmosRtc` keeps it in.
    fadt[108] = 0x32;
    // IAPC_BOOT_ARCH: ISA legacy devices and an 8042 keyboard controller.
    fadt[109..111].copy_from_slice(&0b11u16.to_le_bytes());
    // Flags: WBINVD (0) | RESET_REG_SUP (10)
    fadt[112..116].copy_from_slice(&((1u32 << 0) | (1u32 << 10)).to_le_bytes());
    // RESET_REG GAS (System I/O, 8-bit, port 0xCF9)
    fadt[116] = 1; // System I/O
    fadt[117] = 8; // bit width
    fadt[119] = 1; // byte access
    fadt[120..128].copy_from_slice(&u64::from(ACPI_RESET_PORT).to_le_bytes());
    fadt[128] = 0x06; // reset value
    // X_PM1a_CNT_BLK GAS (ACPI 2.0+ offset 172: System I/O, 16-bit, word access, port 0x604)
    fadt[172] = 1;
    fadt[173] = 16;
    fadt[175] = 2;
    fadt[176..184].copy_from_slice(&u64::from(ACPI_PM1A_CNT_PORT).to_le_bytes());
    // X_PM_TMR_BLK GAS (ACPI 2.0+ offset 208: System I/O, 32-bit, dword access, port 0x608)
    fadt[208] = 1;
    fadt[209] = 32;
    fadt[211] = 3;
    fadt[212..220].copy_from_slice(&u64::from(ACPI_PM_TIMER_PORT).to_le_bytes());
    finalize_table(&mut fadt);

    // MADT (APIC table): header + LAPIC entries + IOAPIC + ISA IRQ0->GSI2 ISO.
    let mut madt = vec![0u8; 44];
    madt[36..40].copy_from_slice(&(LAPIC_DEFAULT_BASE as u32).to_le_bytes());
    madt[40..44].copy_from_slice(&1u32.to_le_bytes()); // PCAT_COMPAT (dual 8259)
    for cpu_id in 0..cpu_count.max(1) {
        // Type 0: Processor Local APIC (8 bytes).
        madt.extend_from_slice(&[0, 8, cpu_id, cpu_id, 1, 0, 0, 0]);
    }
    // Type 1: I/O APIC (12 bytes).
    madt.extend_from_slice(&[1, 12, 0, 0]);
    madt.extend_from_slice(&(IOAPIC_DEFAULT_BASE as u32).to_le_bytes());
    madt.extend_from_slice(&0u32.to_le_bytes()); // GSI base 0
    // Type 2: Interrupt Source Override (IRQ0 -> GSI2).
    madt.extend_from_slice(&[2, 10, 0, 0, 2, 0, 0, 0, 0, 0]);
    write_header(&mut madt, b"APIC", 3, b"FISSAPIC");
    finalize_table(&mut madt);

    // MCFG (44 + 16 = 60 bytes, ECAM placeholder base 0xB000_0000).
    let mut mcfg = vec![0u8; 60];
    mcfg[44..52].copy_from_slice(&0xB000_0000u64.to_le_bytes());
    mcfg[54] = 0; // start bus
    mcfg[55] = 0xFF; // end bus
    write_header(&mut mcfg, b"MCFG", 1, b"FISSMCFG");
    finalize_table(&mut mcfg);

    // RSDT (32-bit pointers: FADT, MADT, MCFG, HPET).
    let mut rsdt = vec![0u8; 36 + 16];
    rsdt[36..40].copy_from_slice(&(fadt_addr as u32).to_le_bytes());
    rsdt[40..44].copy_from_slice(&(madt_addr as u32).to_le_bytes());
    rsdt[44..48].copy_from_slice(&(mcfg_addr as u32).to_le_bytes());
    rsdt[48..52].copy_from_slice(&(hpet_addr as u32).to_le_bytes());
    write_header(&mut rsdt, b"RSDT", 1, b"FISSRSDT");
    finalize_table(&mut rsdt);

    // XSDT (64-bit pointers: FADT, MADT, MCFG, HPET).
    let mut xsdt = vec![0u8; 36 + 32];
    xsdt[36..44].copy_from_slice(&fadt_addr.to_le_bytes());
    xsdt[44..52].copy_from_slice(&madt_addr.to_le_bytes());
    xsdt[52..60].copy_from_slice(&mcfg_addr.to_le_bytes());
    xsdt[60..68].copy_from_slice(&hpet_addr.to_le_bytes());
    write_header(&mut xsdt, b"XSDT", 1, b"FISSXSDT");
    finalize_table(&mut xsdt);

    // RSDP v2 (36 bytes).
    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(b"FISSIO");
    rsdp[15] = 2; // ACPI 2.0+
    rsdp[16..20].copy_from_slice(&(rsdt_addr as u32).to_le_bytes());
    rsdp[8] = acpi_checksum(&rsdp[0..20]);
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
    rsdp[32] = acpi_checksum(&rsdp[0..36]);

    bus.load_phys_bytes(rsdp_addr, &rsdp)?;
    bus.load_phys_bytes(rsdt_addr, &rsdt)?;
    bus.load_phys_bytes(xsdt_addr, &xsdt)?;
    bus.load_phys_bytes(fadt_addr, &fadt)?;
    bus.load_phys_bytes(madt_addr, &madt)?;
    bus.load_phys_bytes(mcfg_addr, &mcfg)?;
    bus.load_phys_bytes(hpet_addr, &hpet)?;
    bus.load_phys_bytes(dsdt_addr, &dsdt)?;

    Ok(AcpiLayout {
        rsdp: rsdp_addr,
        rsdt: rsdt_addr,
        xsdt: xsdt_addr,
        fadt: fadt_addr,
        madt: madt_addr,
        mcfg: mcfg_addr,
        hpet: hpet_addr,
        dsdt: dsdt_addr,
    })
}

/// ACPI Power Management timer (`0x608`), PM1a control (`0x604`), and reset (`0xCF9`).
pub struct AcpiPmDevice {
    pm_timer: u32,
    pm1a_cnt: u16,
    /// Part of the next timer tick, in units of 1 / `CYCLES_PER_SECOND`.
    tick_fraction: u64,
    reset_requested: bool,
    poweroff_requested: bool,
}

impl Default for AcpiPmDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl AcpiPmDevice {
    pub fn new() -> Self {
        Self {
            pm_timer: 0,
            pm1a_cnt: 1, // SCI_EN=1
            tick_fraction: 0,
            reset_requested: false,
            poweroff_requested: false,
        }
    }

    pub fn reset_requested(&self) -> bool {
        self.reset_requested
    }

    pub fn poweroff_requested(&self) -> bool {
        self.poweroff_requested
    }
}

impl IoDevice for AcpiPmDevice {
    fn name(&self) -> &str {
        "acpi_pm"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            ACPI_PM_TIMER_PORT => u64::from(self.pm_timer & 0x00FF_FFFF),
            ACPI_PM1A_CNT_PORT => u64::from(self.pm1a_cnt),
            ACPI_RESET_PORT => 0,
            _ => 0xFFFF_FFFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        match port {
            ACPI_PM1A_CNT_PORT => {
                self.pm1a_cnt = value as u16;
                // SLP_EN (bit 13) triggers S5 poweroff.
                if (value & (1 << 13)) != 0 {
                    self.poweroff_requested = true;
                }
            }
            ACPI_RESET_PORT => {
                if (value & 0x06) != 0 {
                    self.reset_requested = true;
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cycles: u64) {
        let part = cycles % CYCLES_PER_SECOND * PM_TIMER_HZ + self.tick_fraction;
        self.tick_fraction = part % CYCLES_PER_SECOND;
        let ticks = (cycles / CYCLES_PER_SECOND * PM_TIMER_HZ) + part / CYCLES_PER_SECOND;
        // The counter has 24 bits, so the low bits are enough.
        self.pm_timer = self.pm_timer.wrapping_add(ticks as u32) & 0x00FF_FFFF;
    }

    fn reset(&mut self) {
        *self = Self::new();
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

    fn sum_bytes(bus: &SystemBus, addr: u64, len: usize) -> u8 {
        let mut buf = vec![0u8; len];
        bus.read_phys_bytes(addr, &mut buf).unwrap();
        buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
    }

    #[test]
    fn acpi_tables_have_valid_checksums_and_pm_device_works() {
        let mut bus = SystemBus::new();
        bus.map_ram(0xE0000, 0x1000).unwrap();
        let layout = install_acpi_tables(&mut bus, 0xE0000, 2).unwrap();

        assert_eq!(sum_bytes(&bus, layout.rsdp, 20), 0);
        assert_eq!(sum_bytes(&bus, layout.rsdp, 36), 0);
        assert_eq!(sum_bytes(&bus, layout.rsdt, 52), 0);
        assert_eq!(sum_bytes(&bus, layout.xsdt, 68), 0);
        assert_eq!(sum_bytes(&bus, layout.fadt, 244), 0);
        let madt_len = bus.read_phys_u32(layout.madt + 4) as usize;
        assert_eq!(sum_bytes(&bus, layout.madt, madt_len), 0);
        assert_eq!(sum_bytes(&bus, layout.mcfg, 60), 0);
        assert_eq!(sum_bytes(&bus, layout.hpet, 56), 0);
        assert_eq!(sum_bytes(&bus, layout.dsdt, 48), 0);
        assert_eq!(bus.read_phys_u64(layout.fadt + 140), layout.dsdt);
        let mut century_and_boot_arch = [0u8; 3];
        bus.read_phys_bytes(layout.fadt + 108, &mut century_and_boot_arch)
            .unwrap();
        assert_eq!(century_and_boot_arch, [0x32, 0b11, 0]);
        assert_eq!(
            bus.read_phys_u64(layout.fadt + 176),
            u64::from(ACPI_PM1A_CNT_PORT)
        );
        assert_eq!(
            bus.read_phys_u64(layout.fadt + 212),
            u64::from(ACPI_PM_TIMER_PORT)
        );
        assert_eq!(bus.read_phys_u64(layout.hpet + 44), 0xFED0_0000);
        let mut s5 = [0u8; 5];
        bus.read_phys_bytes(layout.dsdt + 36, &mut s5).unwrap();
        assert_eq!(&s5, b"\x08_S5_");

        assert_eq!(bus.read_phys_u32(layout.hpet + 36), HPET_BLOCK_ID);

        let mut pm = AcpiPmDevice::new();
        pm.tick(2800);
        assert_eq!(pm.pio_read(ACPI_PM_TIMER_PORT, 4), 10);
        pm.pio_write(ACPI_PM1A_CNT_PORT, 2, 1 << 13);
        assert!(pm.poweroff_requested());
        pm.pio_write(ACPI_RESET_PORT, 1, 0x06);
        assert!(pm.reset_requested());
    }

    #[test]
    fn tables_stay_disjoint_for_every_cpu_count() {
        for cpus in [1, 24, 255] {
            let mut bus = SystemBus::new();
            bus.map_ram(0xE0000, 0x1000).unwrap();
            let layout = install_acpi_tables(&mut bus, 0xE0000, cpus).unwrap();
            let mut spans = vec![(layout.rsdp, layout.rsdp + 36)];
            for table in [
                layout.rsdt,
                layout.xsdt,
                layout.fadt,
                layout.mcfg,
                layout.hpet,
                layout.dsdt,
                layout.madt,
            ] {
                let len = bus.read_phys_u32(table + 4);
                assert_eq!(sum_bytes(&bus, table, len as usize), 0, "{cpus} CPUs");
                spans.push((table, table + u64::from(len)));
            }
            spans.sort_unstable();
            assert!(spans.windows(2).all(|pair| pair[0].1 <= pair[1].0));
        }
    }
}
