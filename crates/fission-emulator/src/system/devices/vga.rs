//! Minimal VGA text mode (`0xB8000`, 80×25) and Bochs VBE dispi registers (`0x1CE/0x1CF`).

use std::any::Any;

use crate::system::bus::IoDevice;

pub const VGA_TEXT_BASE: u64 = 0xB8000;
pub const VGA_TEXT_COLS: usize = 80;
pub const VGA_TEXT_ROWS: usize = 25;
pub const VGA_TEXT_SIZE: usize = VGA_TEXT_COLS * VGA_TEXT_ROWS * 2;
pub const VGA_CRTC_INDEX: u16 = 0x3D4;
pub const VGA_CRTC_DATA: u16 = 0x3D5;
pub const VBE_DISPI_INDEX: u16 = 0x1CE;
pub const VBE_DISPI_DATA: u16 = 0x1CF;

const VBE_ID_VALUE: u16 = 0xB0C5;

/// Cleanroom VGA text console + Bochs VBE dispi register file.
pub struct VgaDevice {
    text_ram: Vec<u8>,
    crtc_index: u8,
    crtc_regs: [u8; 32],
    vbe_index: u16,
    vbe_regs: [u16; 10],
}

impl Default for VgaDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl VgaDevice {
    pub fn new() -> Self {
        let mut vbe_regs = [0u16; 10];
        vbe_regs[0] = VBE_ID_VALUE; // VBE_DISPI_INDEX_ID
        vbe_regs[1] = 1024; // XRES
        vbe_regs[2] = 768; // YRES
        vbe_regs[3] = 32; // BPP
        Self {
            text_ram: vec![0u8; VGA_TEXT_SIZE],
            crtc_index: 0,
            crtc_regs: [0u8; 32],
            vbe_index: 0,
            vbe_regs,
        }
    }

    pub fn cursor_pos(&self) -> u16 {
        (u16::from(self.crtc_regs[0x0E]) << 8) | u16::from(self.crtc_regs[0x0F])
    }

    pub fn vbe_mode(&self) -> (u16, u16, u16, bool) {
        (
            self.vbe_regs[1],
            self.vbe_regs[2],
            self.vbe_regs[3],
            (self.vbe_regs[4] & 1) != 0,
        )
    }

    /// Render the 80×25 text buffer as trimmed lines (for diagnostics/tests).
    pub fn text_lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(VGA_TEXT_ROWS);
        for row in 0..VGA_TEXT_ROWS {
            let mut s = String::with_capacity(VGA_TEXT_COLS);
            for col in 0..VGA_TEXT_COLS {
                let ch = self.text_ram[(row * VGA_TEXT_COLS + col) * 2];
                if (0x20..=0x7E).contains(&ch) {
                    s.push(ch as char);
                } else {
                    s.push(' ');
                }
            }
            lines.push(s.trim_end().to_string());
        }
        lines
    }
}

impl IoDevice for VgaDevice {
    fn name(&self) -> &str {
        "vga"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        let off = offset as usize;
        let mut out = 0u64;
        for i in 0..usize::from(size) {
            if off + i < self.text_ram.len() {
                out |= u64::from(self.text_ram[off + i]) << (i * 8);
            }
        }
        out
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        let off = offset as usize;
        for i in 0..usize::from(size) {
            if off + i < self.text_ram.len() {
                self.text_ram[off + i] = ((value >> (i * 8)) & 0xFF) as u8;
            }
        }
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            VGA_CRTC_INDEX => u64::from(self.crtc_index),
            VGA_CRTC_DATA => u64::from(self.crtc_regs[usize::from(self.crtc_index & 0x1F)]),
            VBE_DISPI_INDEX => u64::from(self.vbe_index),
            VBE_DISPI_DATA => self
                .vbe_regs
                .get(usize::from(self.vbe_index))
                .copied()
                .map_or(0, u64::from),
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        match port {
            VGA_CRTC_INDEX => self.crtc_index = (value & 0x1F) as u8,
            VGA_CRTC_DATA => {
                self.crtc_regs[usize::from(self.crtc_index & 0x1F)] = (value & 0xFF) as u8;
            }
            VBE_DISPI_INDEX => self.vbe_index = value as u16,
            VBE_DISPI_DATA => {
                if let Some(reg) = self.vbe_regs.get_mut(usize::from(self.vbe_index)) {
                    *reg = value as u16;
                }
            }
            _ => {}
        }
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

    #[test]
    fn vga_text_buffer_crtc_cursor_and_vbe_mode() {
        let mut vga = VgaDevice::new();
        for (i, &b) in b"Fission".iter().enumerate() {
            vga.mmio_write((i * 2) as u64, 2, u64::from(b) | 0x0F00);
        }
        assert_eq!(vga.text_lines()[0], "Fission");

        vga.pio_write(VGA_CRTC_INDEX, 1, 0x0E);
        vga.pio_write(VGA_CRTC_DATA, 1, 0x01);
        vga.pio_write(VGA_CRTC_INDEX, 1, 0x0F);
        vga.pio_write(VGA_CRTC_DATA, 1, 0x23);
        assert_eq!(vga.cursor_pos(), 0x0123);

        vga.pio_write(VBE_DISPI_INDEX, 2, 0);
        assert_eq!(vga.pio_read(VBE_DISPI_DATA, 2), u64::from(VBE_ID_VALUE));
        vga.pio_write(VBE_DISPI_INDEX, 2, 4);
        vga.pio_write(VBE_DISPI_DATA, 2, 0x41);
        assert_eq!(vga.vbe_mode(), (1024, 768, 32, true));
    }
}
