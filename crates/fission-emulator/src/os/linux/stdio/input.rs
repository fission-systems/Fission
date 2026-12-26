//! Input procedures for the standard streams.
use super::{EBADF, Emulator, HleResult, LinuxStdio, Result, SimProcedure, read_string};

struct StdinReader {
    pushed: Option<u8>,
}

impl StdinReader {
    fn new() -> Self {
        Self { pushed: None }
    }

    fn next(&mut self, emu: &mut Emulator) -> Option<u8> {
        if let Some(b) = self.pushed.take() {
            return Some(b);
        }
        emu.guest_stdin(1).into_iter().next()
    }

    fn unread(&mut self, b: u8) {
        self.pushed = Some(b);
    }

    fn finish(self, emu: &mut Emulator) {
        if let Some(b) = self.pushed {
            match emu.stdin_buffer.as_mut() {
                Some(buf) => buf.insert(0, b),
                None => emu.stdin_buffer = Some(vec![b]),
            }
        }
    }
}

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

struct ScanSpec {
    suppress: bool,
    width: usize,
    int_width: usize,
    conv: u8,
}

fn scan_spec(bytes: &[u8], at: &mut usize, ptr_size: usize) -> Option<ScanSpec> {
    let suppress = bytes.get(*at) == Some(&b'*');
    *at += usize::from(suppress);
    let start = *at;
    while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
        *at += 1;
    }
    let width = std::str::from_utf8(&bytes[start..*at])
        .ok()?
        .parse()
        .unwrap_or(usize::MAX);
    let (int_width, skip) = match bytes.get(*at..)? {
        [b'h', b'h', ..] => (1, 2),
        [b'h', ..] => (2, 1),
        [b'l', b'l', ..] => (8, 2),
        [b'l', ..] => (ptr_size, 1),
        _ => (4, 0),
    };
    *at += skip;
    let conv = *bytes.get(*at)?;
    *at += 1;
    Some(ScanSpec {
        suppress,
        width,
        int_width,
        conv,
    })
}

impl StdinReader {
    fn skip_space(&mut self, emu: &mut Emulator) {
        while let Some(b) = self.next(emu) {
            if !b.is_ascii_whitespace() {
                self.unread(b);
                break;
            }
        }
    }

    fn integer(
        &mut self,
        emu: &mut Emulator,
        conv: u8,
        width: usize,
    ) -> std::result::Result<Option<u64>, ()> {
        let mut number = ScanInteger::new(conv);
        for index in 0..width {
            match self.next(emu) {
                None if index == 0 => return Err(()),
                None => break,
                Some(byte) if number.consume(byte, index == 0) => {}
                Some(byte) => {
                    self.unread(byte);
                    break;
                }
            }
        }
        Ok(number.finish())
    }
}

struct ScanInteger {
    radix: u32,
    auto_base: bool,
    prefix_allowed: bool,
    leading_zero: bool,
    negative: bool,
    value: Option<u64>,
}

impl ScanInteger {
    fn new(conv: u8) -> Self {
        Self {
            radix: if matches!(conv, b'x' | b'X') { 16 } else { 10 },
            auto_base: conv == b'i',
            prefix_allowed: matches!(conv, b'i' | b'x' | b'X'),
            leading_zero: false,
            negative: false,
            value: None,
        }
    }

    fn consume(&mut self, byte: u8, first: bool) -> bool {
        if first && matches!(byte, b'+' | b'-') {
            self.negative = byte == b'-';
            return true;
        }
        if self.leading_zero && matches!(byte, b'x' | b'X') {
            self.radix = 16;
            self.value = None;
            self.leading_zero = false;
            return true;
        }
        self.consume_digit(byte)
    }

    fn consume_digit(&mut self, byte: u8) -> bool {
        let Some(digit) = char::from(byte).to_digit(self.radix) else {
            return false;
        };
        self.leading_zero = self.prefix_allowed && byte == b'0';
        self.prefix_allowed = false;
        if self.leading_zero && self.auto_base {
            self.radix = 8;
        }
        self.value = Some(
            self.value
                .unwrap_or(0)
                .wrapping_mul(u64::from(self.radix))
                .wrapping_add(u64::from(digit)),
        );
        true
    }

    fn finish(self) -> Option<u64> {
        let value = self.value?;
        Some(if self.negative {
            value.wrapping_neg()
        } else {
            value
        })
    }
}

impl ScanSpec {
    fn read_text(
        &self,
        reader: &mut StdinReader,
        emu: &mut Emulator,
    ) -> std::result::Result<Vec<u8>, ()> {
        let string = self.conv == b's';
        let width = if !string && self.width == usize::MAX {
            1
        } else {
            self.width
        };
        let mut token = Vec::new();
        while token.len() < width {
            let Some(b) = reader.next(emu) else {
                break;
            };
            if string && b.is_ascii_whitespace() {
                reader.unread(b);
                break;
            }
            token.push(b);
        }
        if token.is_empty() {
            return Err(());
        }
        if string {
            token.push(0);
        }
        Ok(token)
    }

    fn read(
        &self,
        reader: &mut StdinReader,
        emu: &mut Emulator,
    ) -> std::result::Result<Option<Vec<u8>>, ()> {
        if self.conv != b'c' {
            reader.skip_space(emu);
        }
        match self.conv {
            b'd' | b'i' | b'u' | b'x' | b'X' => {
                let value = reader.integer(emu, self.conv, self.width)?;
                Ok(value.map(|v| v.to_le_bytes()[..self.int_width].to_vec()))
            }
            b'c' | b's' => self.read_text(reader, emu).map(Some),
            _ => Ok(None),
        }
    }
}

struct ScanFormat<'a> {
    bytes: &'a [u8],
    offset: usize,
}

enum ScanStep {
    Continue,
    Assigned,
    Mismatch,
    EndOfInput,
}

impl StdinReader {
    fn match_literal(&mut self, emu: &mut Emulator, literal: u8) -> ScanStep {
        match self.next(emu) {
            None => ScanStep::EndOfInput,
            Some(b) if b == literal => ScanStep::Continue,
            Some(b) => {
                self.unread(b);
                ScanStep::Mismatch
            }
        }
    }

    fn scan_step(
        &mut self,
        emu: &mut Emulator,
        format: &mut ScanFormat<'_>,
        arg: usize,
    ) -> Result<ScanStep> {
        let bytes = format.bytes;
        let fi = &mut format.offset;
        let literal = bytes[*fi];
        *fi += 1;
        if literal.is_ascii_whitespace() {
            while bytes.get(*fi).is_some_and(u8::is_ascii_whitespace) {
                *fi += 1;
            }
            self.skip_space(emu);
            return Ok(ScanStep::Continue);
        }
        if literal != b'%' {
            return Ok(self.match_literal(emu, literal));
        }
        let Some(spec) = scan_spec(bytes, fi, usize::from(emu.arch.pointer_size)) else {
            return Ok(ScanStep::Mismatch);
        };
        if spec.conv == b'%' {
            return Ok(self.match_literal(emu, b'%'));
        }
        self.assign(emu, &spec, arg)
    }

    fn assign(&mut self, emu: &mut Emulator, spec: &ScanSpec, arg: usize) -> Result<ScanStep> {
        let value = match spec.read(self, emu) {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(ScanStep::Mismatch),
            Err(()) => return Ok(ScanStep::EndOfInput),
        };
        if spec.suppress {
            return Ok(ScanStep::Continue);
        }
        let dst = emu.read_arg(arg)?;
        if dst == 0 {
            return Ok(ScanStep::Mismatch);
        }
        emu.hle_write(dst, &value)?;
        Ok(ScanStep::Assigned)
    }

    fn scan(&mut self, emu: &mut Emulator, bytes: &[u8]) -> Result<u64> {
        let mut format = ScanFormat { bytes, offset: 0 };
        let mut assigned = 0;
        while format.offset < bytes.len() {
            match self.scan_step(emu, &mut format, assigned + 1)? {
                ScanStep::Continue => {}
                ScanStep::Assigned => assigned += 1,
                ScanStep::EndOfInput if assigned == 0 => return Ok(u64::MAX),
                ScanStep::EndOfInput | ScanStep::Mismatch => break,
            }
        }
        Ok(assigned as u64)
    }
}

/// `int scanf(const char *fmt, ...)` (and `__isoc99_scanf`, `__isoc23_scanf`).
pub struct Scanf;
impl SimProcedure for Scanf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fmt_addr = emu.read_arg(0)?;
        let fmt = read_string(emu, fmt_addr)?;
        let mut reader = StdinReader::new();
        let result = reader.scan(emu, fmt.as_bytes());
        reader.finish(emu);
        emu.write_return_val(result?)?;
        Ok(HleResult::Continue)
    }
}
