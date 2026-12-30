//! Formatted input, once, for every environment that has a `scanf`: the
//! counterpart of [`format`](crate::os::format).
//!
//! C reads formatted input a byte at a time and puts back at most one byte,
//! the one that ended a field. So does this: a conversion reads across as many
//! lines as it takes to find its field, and what it did not use is still in
//! the stream, byte for byte, for whatever reads it next.
//!
//! Supported are whitespace, literals, `%%`, and `%d %i %u %x %e %f %g %c %s`
//! with a width, `*` and the length modifiers. Any other conversion ends the
//! call, as one that matches nothing does, and the count says how far it got.
//! A hexadecimal, infinite or not-a-number `%f` does the same: it is not
//! converted, rather than converted to the zero before its `x`.

use anyhow::Result;

use crate::core::Emulator;
use crate::os::format::{ArgSource, Length};

/// What a scan reads: a stream, or a string in guest memory.
pub struct ScanInput {
    source: Source,
    /// The byte read last, when it was not part of the field.
    pushed: Option<u8>,
}

enum Source {
    Stream(u64),
    Memory { cursor: u64, left: u64 },
}

impl ScanInput {
    /// The stream on descriptor `fd`; 0 is the guest's standard input.
    pub fn stream(fd: u64) -> Self {
        Self::new(Source::Stream(fd))
    }

    /// The string at `address`, up to its NUL or `limit` bytes.
    pub fn memory(address: u64, limit: u64) -> Self {
        Self::new(Source::Memory {
            cursor: address,
            left: limit,
        })
    }

    fn new(source: Source) -> Self {
        Self {
            source,
            pushed: None,
        }
    }

    /// The next byte, or `None` at the end of the input, which a stream then
    /// reports through its end-of-file indicator.
    fn next(&mut self, emu: &mut Emulator) -> Option<u8> {
        if let Some(byte) = self.pushed.take() {
            return Some(byte);
        }
        match &mut self.source {
            Source::Stream(0) => {
                let byte = emu.guest_stdin(1).first().copied();
                if byte.is_none()
                    && let Some(file) = emu.vfs.files.get_mut(&0)
                {
                    file.eof = true;
                }
                byte
            }
            Source::Stream(fd) => emu.vfs.read(*fd, 1).ok()?.first().copied(),
            Source::Memory { cursor, left } => {
                *left = left.checked_sub(1)?;
                let ram = emu.state.ram_space();
                let byte = *emu.state.read_space(ram, *cursor, 1).ok()?.first()?;
                *cursor = cursor.wrapping_add(1);
                if byte == 0 {
                    *left = 0;
                    return None;
                }
                Some(byte)
            }
        }
    }

    fn unread(&mut self, byte: u8) {
        self.pushed = Some(byte);
    }

    /// Read a byte if `wanted` accepts it; one it does not stays unread.
    fn next_if(&mut self, emu: &mut Emulator, wanted: impl FnOnce(u8) -> bool) -> Next {
        match self.next(emu) {
            None => Next::EndOfInput,
            Some(byte) if wanted(byte) => Next::Byte(byte),
            Some(byte) => {
                self.unread(byte);
                Next::Unwanted
            }
        }
    }

    fn skip_space(&mut self, emu: &mut Emulator) {
        while let Next::Byte(_) = self.next_if(emu, |byte| byte.is_ascii_whitespace()) {}
    }

    /// Give a byte that was read but not used back to the stream.
    fn finish(self, emu: &mut Emulator) {
        let (Some(byte), Source::Stream(fd)) = (self.pushed, self.source) else {
            return;
        };
        if fd == 0 {
            emu.unread_guest_stdin(&[byte]);
        } else if let Some(cursor) = emu.vfs.files.get(&fd).map(|file| file.cursor) {
            let _ = emu.vfs.seek(fd, cursor.saturating_sub(1));
        }
    }
}

enum Next {
    Byte(u8),
    Unwanted,
    EndOfInput,
}

/// How one directive of the format ended.
enum Step {
    Matched,
    Assigned,
    Mismatch,
    EndOfInput,
}

/// What a `scanf` passes for the buffer of a `%s` or `%c`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TextBuffer {
    /// Its address: `scanf`.
    Address,
    /// Its address, then its size in characters as an `unsigned int`:
    /// `scanf_s`. A field that does not fit is a matching failure.
    AddressAndSize,
}

/// Scan `input` as `fmt` says, storing through the pointers from `args`.
///
/// The value is `scanf`'s: the number of fields assigned, or `EOF`
/// (`u64::MAX`) when the input ended before the first of them.
pub fn scan_c(
    emu: &mut Emulator,
    mut input: ScanInput,
    fmt: &str,
    args: &mut dyn ArgSource,
    text_buffer: TextBuffer,
) -> Result<u64> {
    let assigned = scan_directives(emu, &mut input, fmt.as_bytes(), args, text_buffer);
    input.finish(emu);
    assigned
}

fn scan_directives(
    emu: &mut Emulator,
    input: &mut ScanInput,
    fmt: &[u8],
    args: &mut dyn ArgSource,
    text_buffer: TextBuffer,
) -> Result<u64> {
    let mut assigned = 0;
    let mut at = 0;
    while let Some(&directive) = fmt.get(at) {
        at += 1;
        let step = if directive.is_ascii_whitespace() {
            input.skip_space(emu);
            Step::Matched
        } else if directive != b'%' {
            literal(emu, input, directive)
        } else if let Some(conversion) = Conversion::parse(fmt, &mut at) {
            conversion.run(emu, input, args, text_buffer)?
        } else {
            Step::Mismatch
        };
        match step {
            Step::Matched => {}
            Step::Assigned => assigned += 1,
            Step::EndOfInput if assigned == 0 => return Ok(u64::MAX),
            Step::EndOfInput | Step::Mismatch => break,
        }
    }
    Ok(assigned)
}

fn literal(emu: &mut Emulator, input: &mut ScanInput, literal: u8) -> Step {
    match input.next_if(emu, |byte| byte == literal) {
        Next::Byte(_) => Step::Matched,
        Next::Unwanted => Step::Mismatch,
        Next::EndOfInput => Step::EndOfInput,
    }
}

/// One `%` directive.
struct Conversion {
    suppress: bool,
    width: usize,
    length: Length,
    kind: u8,
}

/// Where a conversion stores its field.
struct Destination {
    address: u64,
    /// How many characters fit there, for text whose program says so.
    capacity: Option<usize>,
}

/// What a conversion read.
enum Field {
    /// The bytes to store.
    Value(Vec<u8>),
    /// More text than its buffer holds.
    TooLong,
    Mismatch,
    EndOfInput,
}

impl Conversion {
    fn parse(fmt: &[u8], at: &mut usize) -> Option<Self> {
        let suppress = fmt.get(*at) == Some(&b'*');
        *at += usize::from(suppress);
        let start = *at;
        while fmt.get(*at).is_some_and(u8::is_ascii_digit) {
            *at += 1;
        }
        let width = std::str::from_utf8(&fmt[start..*at])
            .ok()?
            .parse()
            .unwrap_or(usize::MAX);
        let length = Length::parse(fmt, at);
        let kind = *fmt.get(*at)?;
        *at += 1;
        Some(Self {
            suppress,
            width,
            length,
            kind,
        })
    }

    fn run(
        &self,
        emu: &mut Emulator,
        input: &mut ScanInput,
        args: &mut dyn ArgSource,
        text_buffer: TextBuffer,
    ) -> Result<Step> {
        if self.kind != b'c' {
            input.skip_space(emu);
        }
        if self.kind == b'%' {
            return Ok(literal(emu, input, b'%'));
        }
        let destination = (!self.suppress).then(|| self.destination(emu, args, text_buffer));
        let capacity = destination.as_ref().and_then(|to| to.capacity);
        let field = match self.kind {
            b'd' | b'i' | b'u' | b'x' | b'X' => self.integer(emu, input),
            b'e' | b'E' | b'f' | b'F' | b'g' | b'G' => self.floating(emu, input),
            b'c' | b's' => self.text(emu, input, capacity),
            _ => Field::Mismatch,
        };
        let (value, step) = match field {
            Field::Value(value) => (value, Step::Assigned),
            // What the buffer holds is an empty string, not part of the field.
            Field::TooLong => (vec![0; usize::from(capacity != Some(0))], Step::Mismatch),
            Field::Mismatch => return Ok(Step::Mismatch),
            Field::EndOfInput => return Ok(Step::EndOfInput),
        };
        let Some(destination) = destination else {
            return Ok(Step::Matched);
        };
        if destination.address == 0 {
            return Ok(Step::Mismatch);
        }
        emu.hle_write(destination.address, &value)?;
        Ok(step)
    }

    /// The arguments that say where the field goes.
    fn destination(
        &self,
        emu: &mut Emulator,
        args: &mut dyn ArgSource,
        text_buffer: TextBuffer,
    ) -> Destination {
        let address = args.next_word(emu);
        let sized = text_buffer == TextBuffer::AddressAndSize && matches!(self.kind, b'c' | b's');
        let capacity = sized.then(|| args.next_word(emu) as u32 as usize);
        Destination { address, capacity }
    }

    fn integer(&self, emu: &mut Emulator, input: &mut ScanInput) -> Field {
        let mut number = Integer::new(self.kind);
        for index in 0..self.width {
            match input.next_if(emu, |byte| number.consume(byte, index == 0)) {
                Next::Byte(_) => {}
                Next::EndOfInput if index == 0 => return Field::EndOfInput,
                Next::Unwanted | Next::EndOfInput => break,
            }
        }
        let Some(value) = number.finish() else {
            return Field::Mismatch;
        };
        let size = self.length.integer_bytes(emu);
        Field::Value(value.to_le_bytes()[..size].to_vec())
    }

    fn floating(&self, emu: &mut Emulator, input: &mut ScanInput) -> Field {
        let mut digits = String::new();
        while digits.len() < self.width {
            match input.next_if(emu, |byte| continues_float(digits.as_bytes(), byte)) {
                Next::Byte(byte) => digits.push(char::from(byte)),
                Next::EndOfInput if digits.is_empty() => return Field::EndOfInput,
                Next::Unwanted | Next::EndOfInput => break,
            }
        }
        // `%f` stores a `float`: a `double` there overwrote the variable after
        // it. Microsoft's `long double` is a `double`; elsewhere it is wider,
        // and is not stored rather than stored wrong.
        let bytes = match self.length {
            Length::Int => digits
                .parse::<f32>()
                .map(|value| value.to_le_bytes().to_vec()),
            Length::Long => digits
                .parse::<f64>()
                .map(|value| value.to_le_bytes().to_vec()),
            Length::LongLong if emu.binary.format == "PE" => digits
                .parse::<f64>()
                .map(|value| value.to_le_bytes().to_vec()),
            _ => return Field::Mismatch,
        };
        bytes.map_or(Field::Mismatch, Field::Value)
    }

    /// `%s` and `%c`, which take bytes, not characters. `capacity` is how many
    /// the buffer holds, if the program said.
    fn text(&self, emu: &mut Emulator, input: &mut ScanInput, capacity: Option<usize>) -> Field {
        let is_string = self.kind == b's';
        let width = if !is_string && self.width == usize::MAX {
            1
        } else {
            self.width
        };
        let terminator = usize::from(is_string);
        let mut bytes = Vec::new();
        while bytes.len() < width {
            let wanted = |byte: u8| !is_string || !byte.is_ascii_whitespace();
            match input.next_if(emu, wanted) {
                Next::Byte(byte) => bytes.push(byte),
                Next::Unwanted | Next::EndOfInput => break,
            }
            if capacity.is_some_and(|capacity| bytes.len() + terminator > capacity) {
                return Field::TooLong;
            }
        }
        // Space was skipped, so nothing at all means that the input ended.
        if bytes.is_empty() {
            return Field::EndOfInput;
        }
        if is_string {
            bytes.push(0);
        }
        Field::Value(bytes)
    }
}

/// Whether `byte` extends the start of a number `digits` to a longer one.
///
/// The `x` of a hexadecimal one does, and what it gives is no decimal number.
fn continues_float(digits: &[u8], byte: u8) -> bool {
    let exponent = digits.iter().position(|digit| matches!(digit, b'e' | b'E'));
    match byte {
        b'0'..=b'9' => true,
        b'+' | b'-' => digits.is_empty() || exponent == Some(digits.len() - 1),
        b'.' => exponent.is_none() && !digits.contains(&b'.'),
        b'e' | b'E' => exponent.is_none() && digits.iter().any(u8::is_ascii_digit),
        b'x' | b'X' => matches!(digits, b"0" | b"+0" | b"-0"),
        _ => false,
    }
}

/// An integer read digit by digit, in the base its conversion or its prefix
/// gives.
struct Integer {
    radix: u32,
    auto_base: bool,
    prefix_allowed: bool,
    leading_zero: bool,
    negative: bool,
    value: Option<u64>,
}

impl Integer {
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
