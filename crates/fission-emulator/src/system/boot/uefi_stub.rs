//! Cleanroom minimal UEFI 2.x System Table stub and PE32+ EFI entry parser.
//!
//! Prepares the memory tables expected by EFI boot stubs (Linux `CONFIG_EFI_STUB`,
//! Windows `bootmgfw.efi` / `winload.efi` early checks):
//! - `EFI_SYSTEM_TABLE` (`Signature = "IBI SYST"`, `Revision = 2.70`)
//! - `EFI_BOOT_SERVICES` / `EFI_RUNTIME_SERVICES` headers
//! - `EFI_CONFIGURATION_TABLE` entry carrying `ACPI_20_TABLE_GUID` → `RSDP`

use crate::system::bus::{BusError, SystemBus};

pub const EFI_SYSTEM_TABLE_SIG: u64 = 0x5453_5953_2049_4249; // "IBI SYST"
pub const EFI_BOOT_SERVICES_SIG: u64 = 0x5652_4553_544F_4F42; // "BOOTSERV"
pub const EFI_RUNTIME_SERVICES_SIG: u64 = 0x5652_4553_544E_5552; // "RUNTSERV"
pub const EFI_2_70_REVISION: u32 = (2 << 16) | 70;

/// ACPI 2.0 Table GUID (`8868E871-E4F1-11D3-BC22-0080C73C8881`).
pub const ACPI_20_TABLE_GUID: [u8; 16] = [
    0x71, 0xE8, 0x68, 0x88, 0xF1, 0xE4, 0xD3, 0x11, 0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiTableLayout {
    pub system_table: u64,
    pub boot_services: u64,
    pub runtime_services: u64,
    pub config_table: u64,
    pub rsdp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UefiError {
    #[error("PE32+ image too small ({0} bytes)")]
    TooSmall(usize),
    #[error("invalid MZ DOS signature")]
    InvalidMz,
    #[error("invalid PE signature")]
    InvalidPe,
    #[error("not a PE32+ (64-bit) image (magic=0x{0:04X})")]
    NotPe32Plus(u16),
    #[error("bus error: {0}")]
    Bus(#[from] BusError),
}

/// Parsed PE32+ entry metadata for a UEFI application / Windows boot stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pe32PlusEntry {
    pub machine: u16,
    pub subsystem: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
}

impl Pe32PlusEntry {
    pub fn parse(image: &[u8]) -> Result<Self, UefiError> {
        if image.len() < 0x100 {
            return Err(UefiError::TooSmall(image.len()));
        }
        if &image[0..2] != b"MZ" {
            return Err(UefiError::InvalidMz);
        }
        let pe_off =
            u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]) as usize;
        if pe_off.checked_add(0x78).is_none_or(|end| end > image.len()) {
            return Err(UefiError::TooSmall(image.len()));
        }
        if &image[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err(UefiError::InvalidPe);
        }
        let coff = pe_off + 4;
        let machine = u16::from_le_bytes([image[coff], image[coff + 1]]);
        let opt = coff + 20;
        let magic = u16::from_le_bytes([image[opt], image[opt + 1]]);
        if magic != 0x020B {
            return Err(UefiError::NotPe32Plus(magic));
        }
        let entry_rva = u32::from_le_bytes([
            image[opt + 16],
            image[opt + 17],
            image[opt + 18],
            image[opt + 19],
        ]);
        let image_base = u64::from_le_bytes([
            image[opt + 24],
            image[opt + 25],
            image[opt + 26],
            image[opt + 27],
            image[opt + 28],
            image[opt + 29],
            image[opt + 30],
            image[opt + 31],
        ]);
        let size_of_image = u32::from_le_bytes([
            image[opt + 56],
            image[opt + 57],
            image[opt + 58],
            image[opt + 59],
        ]);
        let subsystem = u16::from_le_bytes([image[opt + 68], image[opt + 69]]);
        Ok(Self {
            machine,
            subsystem,
            image_base,
            entry_rva,
            size_of_image,
        })
    }
}

/// Write a minimal valid UEFI 2.70 `EFI_SYSTEM_TABLE` pointing its ACPI 2.0
/// configuration table entry to `rsdp_addr`.
pub fn install_uefi_tables(
    bus: &mut SystemBus,
    base_phys: u64,
    rsdp_addr: u64,
) -> Result<UefiTableLayout, BusError> {
    let system_table = base_phys;
    let boot_services = base_phys + 0x0100;
    let runtime_services = base_phys + 0x0300;
    let config_table = base_phys + 0x0400;

    // EFI_BOOT_SERVICES header (24 bytes).
    let mut bs = [0u8; 24];
    bs[0..8].copy_from_slice(&EFI_BOOT_SERVICES_SIG.to_le_bytes());
    bs[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    bs[12..16].copy_from_slice(&24u32.to_le_bytes());
    bus.load_phys_bytes(boot_services, &bs)?;

    // EFI_RUNTIME_SERVICES header (24 bytes).
    let mut rs = [0u8; 24];
    rs[0..8].copy_from_slice(&EFI_RUNTIME_SERVICES_SIG.to_le_bytes());
    rs[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    rs[12..16].copy_from_slice(&24u32.to_le_bytes());
    bus.load_phys_bytes(runtime_services, &rs)?;

    // EFI_CONFIGURATION_TABLE[0]: ACPI 2.0 GUID -> RSDP.
    let mut cfg = [0u8; 24];
    cfg[0..16].copy_from_slice(&ACPI_20_TABLE_GUID);
    cfg[16..24].copy_from_slice(&rsdp_addr.to_le_bytes());
    bus.load_phys_bytes(config_table, &cfg)?;

    // EFI_SYSTEM_TABLE (120 bytes per UEFI 2.70 §4.3).
    let mut st = [0u8; 120];
    st[0..8].copy_from_slice(&EFI_SYSTEM_TABLE_SIG.to_le_bytes());
    st[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    st[12..16].copy_from_slice(&120u32.to_le_bytes());
    st[88..96].copy_from_slice(&runtime_services.to_le_bytes());
    st[96..104].copy_from_slice(&boot_services.to_le_bytes());
    st[104..112].copy_from_slice(&1u64.to_le_bytes()); // NumberOfTableEntries
    st[112..120].copy_from_slice(&config_table.to_le_bytes());
    bus.load_phys_bytes(system_table, &st)?;

    Ok(UefiTableLayout {
        system_table,
        boot_services,
        runtime_services,
        config_table,
        rsdp: rsdp_addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::devices::install_acpi_tables;

    #[test]
    fn uefi_system_table_links_acpi20_rsdp_and_parses_pe32_plus() {
        let mut bus = SystemBus::new();
        bus.map_ram(0xE0000, 0x2000).unwrap();
        let acpi = install_acpi_tables(&mut bus, 0xE0000, 1).unwrap();
        let uefi = install_uefi_tables(&mut bus, 0xE1000, acpi.rsdp).unwrap();

        assert_eq!(bus.read_phys_u64(uefi.system_table), EFI_SYSTEM_TABLE_SIG);
        assert_eq!(
            bus.read_phys_u64(uefi.system_table + 88),
            uefi.runtime_services
        );
        assert_eq!(
            bus.read_phys_u64(uefi.system_table + 96),
            uefi.boot_services
        );
        assert_eq!(bus.read_phys_u64(uefi.system_table + 104), 1);
        let cfg_ptr = bus.read_phys_u64(uefi.system_table + 112);
        let mut guid = [0u8; 16];
        bus.read_phys_bytes(cfg_ptr, &mut guid).unwrap();
        assert_eq!(guid, ACPI_20_TABLE_GUID);
        assert_eq!(bus.read_phys_u64(cfg_ptr + 16), acpi.rsdp);

        // Minimal synthetic PE32+ EFI application header.
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        let opt = 0x84 + 20;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 24..opt + 32].copy_from_slice(&0x0010_0000u64.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
        pe[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI Application
        let entry = Pe32PlusEntry::parse(&pe).unwrap();
        assert_eq!(entry.machine, 0x8664);
        assert_eq!(entry.subsystem, 10);
        assert_eq!(entry.entry_rva, 0x1000);

        // Overflowing e_lfanew must return TooSmall instead of wrapping on 32-bit targets.
        let mut bad_pe = vec![0u8; 0x100];
        bad_pe[0..2].copy_from_slice(b"MZ");
        bad_pe[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            Pe32PlusEntry::parse(&bad_pe),
            Err(UefiError::TooSmall(0x100))
        );
    }
}
