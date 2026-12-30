//! Input procedures for the standard streams.
use super::{EBADF, Emulator, HleResult, LinuxStdio, Result, SimProcedure, read_string};
use crate::os::format::CallArgs;
use crate::os::scan::{ScanInput, TextBuffer, scan_c};

/// `int getchar(void)`
pub struct Getchar;
impl SimProcedure for Getchar {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let ret = match emu.guest_stdin(1).into_iter().next() {
            Some(b) => u64::from(b),
            None => (-1i64) as u64,
        };
        emu.write_return_val(ret)?;
        Ok(HleResult::Continue)
    }
}

fn read_line_bytes(limit: usize, mut next: impl FnMut() -> Option<u8>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(limit.min(256));
    while bytes.len() < limit {
        let Some(byte) = next() else { break };
        bytes.push(byte);
        if byte == b'\n' {
            break;
        }
    }
    bytes
}

/// `char *fgets(char *s, int size, FILE *stream)`
pub struct Fgets;
impl SimProcedure for Fgets {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.read_arg(0)?;
        let size = emu.read_arg(1)? as u32 as i32;
        let file = emu.read_arg(2)?;
        let Some(fd) = LinuxStdio::file_fd(emu, file) else {
            emu.set_errno(EBADF)?;
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        };
        if size <= 0 || buf == 0 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        let max_bytes = (size - 1) as usize;
        let mut out = read_line_bytes(max_bytes, || {
            if fd == 0 {
                emu.guest_stdin(1).into_iter().next()
            } else {
                emu.vfs.read(fd, 1).ok()?.into_iter().next()
            }
        });
        if out.is_empty() && size > 1 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        out.push(0);
        emu.hle_write(buf, &out)?;
        emu.write_return_val(buf)?;
        Ok(HleResult::Continue)
    }
}

/// `char *gets(char *s)` — reads stdin up to newline (discarded) or EOF.
pub struct Gets;
impl SimProcedure for Gets {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.read_arg(0)?;
        if buf == 0 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        const MAX_GETS: usize = 1 << 20;
        let mut out = Vec::new();
        let mut saw_any = false;
        while out.len() < MAX_GETS {
            let Some(b) = emu.guest_stdin(1).into_iter().next() else {
                break;
            };
            saw_any = true;
            if b == b'\n' {
                break;
            }
            out.push(b);
        }
        if !saw_any {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        out.push(0);
        emu.hle_write(buf, &out)?;
        emu.write_return_val(buf)?;
        Ok(HleResult::Continue)
    }
}

/// `int scanf(const char *fmt, ...)` (and `__isoc99_scanf`, `__isoc23_scanf`).
pub struct Scanf;
impl SimProcedure for Scanf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fmt_addr = emu.read_arg(0)?;
        let fmt = read_string(emu, fmt_addr)?;
        let assigned = scan_c(
            emu,
            ScanInput::stream(0),
            &fmt,
            &mut CallArgs::new(1),
            TextBuffer::Address,
        )?;
        emu.write_return_val(assigned)?;
        Ok(HleResult::Continue)
    }
}
