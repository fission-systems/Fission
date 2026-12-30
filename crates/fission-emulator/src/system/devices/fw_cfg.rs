//! Cleanroom `fw_cfg` firmware configuration device (ports `0x510` selector, `0x511` data).
//!
//! Tells a guest the CPU count, the RAM size and named files. The selector and
//! data ports only: no DMA interface, and no file is there unless
//! [`FwCfgDevice::add_file`] put it there (`PcMachine` adds none).

use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::system::bus::IoDevice;

pub const FW_CFG_SELECTOR: u16 = 0x510;
pub const FW_CFG_DATA: u16 = 0x511;

pub const FW_CFG_SIGNATURE: u16 = 0x0000;
pub const FW_CFG_ID: u16 = 0x0001;
pub const FW_CFG_RAM_SIZE: u16 = 0x0003;
pub const FW_CFG_NB_CPUS: u16 = 0x0005;
pub const FW_CFG_FILE_DIR: u16 = 0x0019;
const FW_CFG_FILE_FIRST: u16 = 0x0020;

/// Cleanroom `fw_cfg` register & named-file directory device.
pub struct FwCfgDevice {
    selector: u16,
    offset: usize,
    ram_bytes: u64,
    cpu_count: u16,
    files: BTreeMap<String, Vec<u8>>,
}

impl FwCfgDevice {
    pub fn new(ram_bytes: u64, cpu_count: u16) -> Self {
        Self {
            selector: 0,
            offset: 0,
            ram_bytes,
            cpu_count: cpu_count.max(1),
            files: BTreeMap::new(),
        }
    }

    /// Add a firmware file exposed through `FW_CFG_FILE_DIR` (`0x0019`).
    pub fn add_file(&mut self, name: impl Into<String>, data: Vec<u8>) {
        self.files.insert(name.into(), data);
    }

    fn current_bytes(&self) -> Cow<'_, [u8]> {
        let owned = match self.selector {
            FW_CFG_SIGNATURE => return Cow::Borrowed(b"QEMU"),
            FW_CFG_ID => 0x0000_0001u32.to_le_bytes().to_vec(),
            FW_CFG_RAM_SIZE => self.ram_bytes.to_le_bytes().to_vec(),
            FW_CFG_NB_CPUS => self.cpu_count.to_le_bytes().to_vec(),
            FW_CFG_FILE_DIR => {
                // Big-endian count followed by 64-byte entries:
                // size (be32), select (be16), reserved (be16), name[56].
                let mut out = Vec::with_capacity(4 + self.files.len() * 64);
                out.extend_from_slice(&(self.files.len() as u32).to_be_bytes());
                for (i, (name, data)) in self.files.iter().enumerate() {
                    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                    out.extend_from_slice(&(FW_CFG_FILE_FIRST + i as u16).to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    let mut name_buf = [0u8; 56];
                    let bytes = name.as_bytes();
                    let n = bytes.len().min(55);
                    name_buf[..n].copy_from_slice(&bytes[..n]);
                    out.extend_from_slice(&name_buf);
                }
                out
            }
            sel if sel >= FW_CFG_FILE_FIRST => {
                let idx = (sel - FW_CFG_FILE_FIRST) as usize;
                let file = self.files.values().nth(idx);
                return Cow::Borrowed(file.map_or(&[], Vec::as_slice));
            }
            _ => return Cow::Borrowed(&[]),
        };
        Cow::Owned(owned)
    }
}

impl IoDevice for FwCfgDevice {
    fn name(&self) -> &str {
        "fw_cfg"
    }

    fn pio_read(&mut self, port: u16, size: u8) -> u64 {
        if port != FW_CFG_DATA {
            return 0xFF;
        }
        let data = self.current_bytes();
        let mut out = 0u64;
        for i in 0..usize::from(size) {
            let b = data.get(self.offset.saturating_add(i)).copied();
            out |= u64::from(b.unwrap_or(0)) << (i * 8);
        }
        self.offset = self.offset.saturating_add(usize::from(size));
        out
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        if port == FW_CFG_SELECTOR {
            self.selector = value as u16;
            self.offset = 0;
        }
    }

    fn reset(&mut self) {
        self.selector = 0;
        self.offset = 0;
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

    #[test]
    fn fw_cfg_reports_signature_cpus_ram_and_files() {
        let mut cfg = FwCfgDevice::new(256 * 1024 * 1024, 4);
        cfg.add_file("etc/bootorder", b"/pci@i0cf8\n".to_vec());

        cfg.pio_write(FW_CFG_SELECTOR, 2, u64::from(FW_CFG_SIGNATURE));
        assert_eq!(
            cfg.pio_read(FW_CFG_DATA, 4),
            u64::from(u32::from_le_bytes(*b"QEMU"))
        );

        cfg.pio_write(FW_CFG_SELECTOR, 2, u64::from(FW_CFG_NB_CPUS));
        assert_eq!(cfg.pio_read(FW_CFG_DATA, 2), 4);

        cfg.pio_write(FW_CFG_SELECTOR, 2, u64::from(FW_CFG_RAM_SIZE));
        assert_eq!(cfg.pio_read(FW_CFG_DATA, 8), 256 * 1024 * 1024);

        cfg.pio_write(FW_CFG_SELECTOR, 2, u64::from(FW_CFG_FILE_DIR));
        let count_be = (cfg.pio_read(FW_CFG_DATA, 4) as u32).to_be();
        assert_eq!(count_be, 1);

        cfg.pio_write(FW_CFG_SELECTOR, 2, u64::from(FW_CFG_FILE_FIRST));
        let mut out = Vec::new();
        for _ in 0..11 {
            out.push(cfg.pio_read(FW_CFG_DATA, 1) as u8);
        }
        assert_eq!(&out, b"/pci@i0cf8\n");
    }
}
