//! The opcodes of pickle protocols 0 to 5 and their arguments, read as
//! CPython reads them.
//!
//! An argument CPython refuses is [`Fault::Invalid`]. Where `_pickle.c` and
//! `pickle.py` differ, or CPython's versions or platforms do, the most
//! permissive one is followed. No value is built.

use std::io;

use crate::limits::CLASSIFIED_NAME_BYTES;
use crate::source::{ByteOrder, Reader};

/// One opcode, named as in CPython's `pickle.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opcode {
    Mark,
    Stop,
    Pop,
    PopMark,
    Dup,
    Float,
    Int,
    BinInt,
    BinInt1,
    Long,
    BinInt2,
    None,
    PersId,
    BinPersId,
    Reduce,
    String,
    BinString,
    ShortBinString,
    Unicode,
    BinUnicode,
    Append,
    Build,
    Global,
    Dict,
    EmptyDict,
    Appends,
    Get,
    BinGet,
    Inst,
    LongBinGet,
    List,
    EmptyList,
    Obj,
    Put,
    BinPut,
    LongBinPut,
    SetItem,
    Tuple,
    EmptyTuple,
    SetItems,
    BinFloat,
    Proto,
    NewObj,
    Ext1,
    Ext2,
    Ext4,
    Tuple1,
    Tuple2,
    Tuple3,
    NewTrue,
    NewFalse,
    Long1,
    Long4,
    BinBytes,
    ShortBinBytes,
    ShortBinUnicode,
    BinUnicode8,
    BinBytes8,
    EmptySet,
    AddItems,
    FrozenSet,
    NewObjEx,
    StackGlobal,
    Memoize,
    Frame,
    ByteArray8,
    NextBuffer,
    ReadonlyBuffer,
}

impl Opcode {
    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            b'(' => Self::Mark,
            b'.' => Self::Stop,
            b'0' => Self::Pop,
            b'1' => Self::PopMark,
            b'2' => Self::Dup,
            b'F' => Self::Float,
            b'I' => Self::Int,
            b'J' => Self::BinInt,
            b'K' => Self::BinInt1,
            b'L' => Self::Long,
            b'M' => Self::BinInt2,
            b'N' => Self::None,
            b'P' => Self::PersId,
            b'Q' => Self::BinPersId,
            b'R' => Self::Reduce,
            b'S' => Self::String,
            b'T' => Self::BinString,
            b'U' => Self::ShortBinString,
            b'V' => Self::Unicode,
            b'X' => Self::BinUnicode,
            b'a' => Self::Append,
            b'b' => Self::Build,
            b'c' => Self::Global,
            b'd' => Self::Dict,
            b'}' => Self::EmptyDict,
            b'e' => Self::Appends,
            b'g' => Self::Get,
            b'h' => Self::BinGet,
            b'i' => Self::Inst,
            b'j' => Self::LongBinGet,
            b'l' => Self::List,
            b']' => Self::EmptyList,
            b'o' => Self::Obj,
            b'p' => Self::Put,
            b'q' => Self::BinPut,
            b'r' => Self::LongBinPut,
            b's' => Self::SetItem,
            b't' => Self::Tuple,
            b')' => Self::EmptyTuple,
            b'u' => Self::SetItems,
            b'G' => Self::BinFloat,
            0x80 => Self::Proto,
            0x81 => Self::NewObj,
            0x82 => Self::Ext1,
            0x83 => Self::Ext2,
            0x84 => Self::Ext4,
            0x85 => Self::Tuple1,
            0x86 => Self::Tuple2,
            0x87 => Self::Tuple3,
            0x88 => Self::NewTrue,
            0x89 => Self::NewFalse,
            0x8a => Self::Long1,
            0x8b => Self::Long4,
            b'B' => Self::BinBytes,
            b'C' => Self::ShortBinBytes,
            0x8c => Self::ShortBinUnicode,
            0x8d => Self::BinUnicode8,
            0x8e => Self::BinBytes8,
            0x8f => Self::EmptySet,
            0x90 => Self::AddItems,
            0x91 => Self::FrozenSet,
            0x92 => Self::NewObjEx,
            0x93 => Self::StackGlobal,
            0x94 => Self::Memoize,
            0x95 => Self::Frame,
            0x96 => Self::ByteArray8,
            0x97 => Self::NextBuffer,
            0x98 => Self::ReadonlyBuffer,
            _ => return Option::None,
        })
    }
}

/// What followed an opcode.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Argument {
    /// Nothing, or data that nothing looks at yet.
    Consumed,
    /// The operand of `PROTO`.
    Protocol(u8),
    /// The module and the name of `GLOBAL` and `INST`, each cut just past
    /// [`CLASSIFIED_NAME_BYTES`].
    Names(Vec<u8>, Vec<u8>),
    /// The names of an `INST` whose name line the input ends in. `pickle.py`
    /// takes the last byte off any line, and so imports all the same.
    CutNames(Vec<u8>, Vec<u8>),
    /// The length of the frame that `FRAME` starts.
    Frame(u64),
}

/// Why an instruction could not be read.
#[derive(Debug)]
pub(crate) enum Fault {
    /// The input ends inside it.
    Truncated,
    /// CPython refuses it.
    Invalid,
    Io(io::Error),
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(error)
        }
    }
}

/// Read the argument of `opcode`. Data with a declared length is skipped.
pub(crate) fn argument(reader: &mut Reader<'_>, opcode: Opcode) -> Result<Argument, Fault> {
    use Opcode as Op;
    match opcode {
        Op::Proto => {
            let protocol = reader.u8()?;
            require(protocol <= 5)?;
            return Ok(Argument::Protocol(protocol));
        }
        Op::Global => {
            let module = name(reader)?;
            let name = name(reader)?;
            return Ok(Argument::Names(module, name));
        }
        Op::Inst => {
            let module = name(reader)?;
            let (mut name, ended) = kept_line(reader)?;
            if !ended {
                if name.len() <= CLASSIFIED_NAME_BYTES {
                    name.pop();
                }
                return Ok(Argument::CutNames(module, name));
            }
            require(!name.is_empty())?;
            return Ok(Argument::Names(module, name));
        }
        Op::BinInt1 | Op::BinGet | Op::BinPut => reader.skip(1)?,
        Op::BinInt2 => reader.skip(2)?,
        Op::BinInt | Op::LongBinGet | Op::LongBinPut => reader.skip(4)?,
        Op::BinFloat => reader.skip(8)?,
        // A frame's length is not enforced: `pickle.py` runs what is there.
        Op::Frame => return Ok(Argument::Frame(reader.u64(ByteOrder::Little)?)),
        Op::Ext1 => require(reader.u8()? != 0)?,
        Op::Ext2 => require(reader.u16(ByteOrder::Little)? != 0)?,
        Op::Ext4 => require(signed(reader)? > 0)?,
        Op::Long1 | Op::ShortBinString | Op::ShortBinBytes | Op::ShortBinUnicode => {
            let length = reader.u8()?;
            reader.skip(u64::from(length))?;
        }
        Op::Long4 | Op::BinString => {
            let length = u64::try_from(signed(reader)?).map_err(|_| Fault::Invalid)?;
            reader.skip(length)?;
        }
        Op::BinBytes | Op::BinUnicode => {
            let length = reader.u32(ByteOrder::Little)?;
            reader.skip(u64::from(length))?;
        }
        Op::BinBytes8 | Op::ByteArray8 | Op::BinUnicode8 => {
            let length = reader.u64(ByteOrder::Little)?;
            reader.skip(length)?;
        }
        Op::Int => {
            integer(reader, Integer::Int)?;
        }
        Op::Long => {
            integer(reader, Integer::Long)?;
        }
        Op::Get => {
            integer(reader, Integer::Index)?;
        }
        Op::Put => require(!integer(reader, Integer::Index)?)?,
        Op::Float => float(reader)?,
        Op::String => quoted(reader)?,
        Op::Unicode => {
            line(reader, |_| {})?;
        }
        Op::PersId => {
            let mut ascii = true;
            line(reader, |piece| ascii &= piece.is_ascii())?;
            require(ascii)?;
        }
        _ => {}
    }
    Ok(Argument::Consumed)
}

/// `a.b_c.D2`: what a module or a qualified name looks like.
pub(crate) fn is_dotted_identifier(name: &[u8]) -> bool {
    name.len() <= CLASSIFIED_NAME_BYTES
        && name.split(|&byte| byte == b'.').all(|word| {
            word.split_first().is_some_and(|(&first, rest)| {
                (first.is_ascii_alphabetic() || first == b'_')
                    && rest
                        .iter()
                        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
        })
}

fn require(met: bool) -> Result<(), Fault> {
    if met { Ok(()) } else { Err(Fault::Invalid) }
}

fn signed(reader: &mut Reader<'_>) -> Result<i32, Fault> {
    Ok(i32::from_le_bytes(
        reader.u32(ByteOrder::Little)?.to_le_bytes(),
    ))
}

/// A newline-terminated argument, handed to `each` in pieces. Its length
/// without the newline.
fn line(reader: &mut Reader<'_>, mut each: impl FnMut(&[u8])) -> Result<u64, Fault> {
    let mut length = 0;
    let ended = reader.until(b'\n', |piece| {
        length += piece.len() as u64;
        each(piece);
    })?;
    if ended {
        Ok(length)
    } else {
        Err(Fault::Truncated)
    }
}

/// A line kept up to just past [`CLASSIFIED_NAME_BYTES`], and whether a newline
/// ends it.
fn kept_line(reader: &mut Reader<'_>) -> Result<(Vec<u8>, bool), Fault> {
    let mut kept = Vec::new();
    let ended = reader.until(b'\n', |piece| {
        let room = (CLASSIFIED_NAME_BYTES + 1).saturating_sub(kept.len());
        kept.extend_from_slice(&piece[..piece.len().min(room)]);
    })?;
    Ok((kept, ended))
}

/// A module or a global name: a line that is not empty.
fn name(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fault> {
    let (kept, ended) = kept_line(reader)?;
    if !ended {
        return Err(Fault::Truncated);
    }
    require(!kept.is_empty())?;
    Ok(kept)
}

/// Which opcode an integer is the argument of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Integer {
    Int,
    Long,
    /// The memo index of `GET` and `PUT`.
    Index,
}

/// An integer as `int()` reads it: digits, a sign, underscores and surrounding
/// space, ending at a NUL byte if there is one. Whether it is negative.
///
/// `INT` and `LONG` also take the prefixes `0x`, `0o` and `0b`, which CPython
/// reads in base 0 up to 3.12; the memo opcodes are decimal. `LONG` may write
/// an `L` last. An `INT` line that starts with NUL is 0: glibc's `strtol`
/// converts nothing from it and sets no `errno`.
fn integer(reader: &mut Reader<'_>, kind: Integer) -> Result<bool, Fault> {
    let (mut digits, mut nonzero, mut minus) = (false, false, false);
    let (mut ended, mut suffix, mut bad) = (false, false, false);
    let (mut radix, mut lone_zero, mut first, mut nul_first) = (10, false, true, false);
    line(reader, |piece| {
        for &byte in piece {
            // `L` is taken off only when it is the last byte of the line.
            bad |= suffix;
            let at_start = std::mem::replace(&mut first, false);
            if ended {
                continue;
            }
            if std::mem::take(&mut lone_zero) && kind != Integer::Index {
                let prefixed = match byte {
                    b'x' | b'X' => Some(16),
                    b'o' | b'O' => Some(8),
                    b'b' | b'B' => Some(2),
                    _ => None,
                };
                if let Some(prefixed) = prefixed {
                    radix = prefixed;
                    digits = false;
                    continue;
                }
            }
            if char::from(byte).is_digit(radix) {
                lone_zero = radix == 10 && !digits && byte == b'0';
                digits = true;
                nonzero |= byte != b'0';
                continue;
            }
            match byte {
                b'-' => minus = true,
                b'+' | b'_' | b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {}
                0 => {
                    ended = true;
                    nul_first = at_start && kind == Integer::Int;
                }
                b'L' if kind == Integer::Long => suffix = true,
                _ => bad = true,
            }
        }
    })?;
    require(nul_first || (digits && !bad))?;
    Ok(minus && nonzero)
}

/// A float as `float()` reads it in `pickle.py`: digits, a sign, a point and an
/// exponent, or `inf` and `nan`, with underscores and surrounding space, which
/// `_pickle.c` refuses.
fn float(reader: &mut Reader<'_>) -> Result<(), Fault> {
    let (mut any, mut ended, mut bad) = (false, false, false);
    line(reader, |piece| {
        for &byte in piece {
            if ended {
                continue;
            }
            match byte {
                0 => ended = true,
                b'0'..=b'9' | b'+' | b'-' | b'.' => any = true,
                _ if b"eEinfatyINFATY".contains(&byte) => any = true,
                b'_' | b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {}
                _ => bad = true,
            }
        }
    })?;
    require(any && !bad)
}

/// The argument of `STRING`: quoted, with the same quote at both ends.
fn quoted(reader: &mut Reader<'_>) -> Result<(), Fault> {
    let (mut first, mut last) = (None, None);
    let length = line(reader, |piece| {
        first = first.or_else(|| piece.first().copied());
        last = piece.last().copied().or(last);
    })?;
    require(length >= 2 && first == last && matches!(first, Some(b'\'' | b'"')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_opcode_of_protocols_0_to_5_is_known_and_no_other_byte() {
        // The codes of CPython's `pickletools.opcodes`.
        let known: [u8; 68] = [
            40, 41, 46, 48, 49, 50, 66, 67, 70, 71, 73, 74, 75, 76, 77, 78, 80, 81, 82, 83, 84, 85,
            86, 88, 93, 97, 98, 99, 100, 101, 103, 104, 105, 106, 108, 111, 112, 113, 114, 115,
            116, 117, 125, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141,
            142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152,
        ];
        for byte in 0..=u8::MAX {
            let decoded = Opcode::from_byte(byte);
            assert_eq!(decoded.is_some(), known.contains(&byte), "{byte:#04x}");
        }
    }

    #[test]
    fn an_identifier_is_dotted_ascii_words() {
        for name in ["os", "os.path", "__builtin__", "_a.b2", "A"] {
            assert!(is_dotted_identifier(name.as_bytes()), "{name}");
        }
        for name in [
            "", ".", "os.", ".os", "a..b", "2a", "a b", "a-b", "é", "a\0",
        ] {
            assert!(!is_dotted_identifier(name.as_bytes()), "{name:?}");
        }
        assert!(is_dotted_identifier(&[b'a'; 4096]));
        assert!(!is_dotted_identifier(&[b'a'; 4097]));
    }
}
