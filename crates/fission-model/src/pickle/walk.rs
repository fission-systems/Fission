//! A walk over pickle streams that keeps the depth of the stack, the marks and
//! where the frame ends, and nothing else.
//!
//! It tells what a stream references before CPython would stop: an opcode that
//! would take from below the innermost mark ends the walk, and nothing after it
//! counts. `INST` is the exception: `pickle.py` imports before it looks for the
//! mark. After `STOP` it goes on with the next pickle, as the legacy
//! `torch.save` format is several in a row.
//!
//! The walk reads the stream in a line. A reader of a file object does not when
//! a read crosses the end of a frame: CPython's `_pickle.c` then drops the rest
//! of the frame and reads from after it. No pickler writes such a stream, so
//! the walk only records that it met one.

use std::io;

use super::opcodes::{Argument, Fault, Opcode, argument, is_dotted_identifier};
use crate::source::{Reader, Source};

/// What a walk met.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    /// The `PROTO` operand at the start of the input.
    pub(crate) protocol: Option<u8>,
    pub(crate) imports: u64,
    pub(crate) calls: u64,
    pub(crate) persistent_loads: u64,
    /// The offset of the first import, call or persistent load.
    pub(crate) first_reference: Option<u64>,
    /// The offset of the first call, or of the first import of something by
    /// its name. Loading the stream would import or run it, where an extension
    /// code or a persistent id means something only to some loaders.
    pub(crate) first_import_or_call: Option<u64>,
    /// Pickles that reached `STOP`.
    pub(crate) complete_pickles: u64,
    /// Whether a pickle that imported something reached its `STOP`, or an
    /// `INST` that finds no mark has a `STOP` right after it.
    pub(crate) completed_import: bool,
    /// The offset of the first instruction that reads across the end of a
    /// frame, so that what follows depends on the reader.
    pub(crate) crossed_frame: Option<u64>,
    pub(crate) end: WalkEnd,
}

impl Walk {
    /// Whether anything outside the stream was named or run.
    pub(crate) fn references(&self) -> bool {
        self.imports > 0 || self.calls > 0 || self.persistent_loads > 0
    }
}

/// Why a walk ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum WalkEnd {
    /// The input ended between two opcodes.
    #[default]
    EndOfInput,
    /// Something that is not a pickle follows a complete one.
    TrailingBytes,
    /// The input ends inside an argument.
    Truncated,
    /// The first pickle is not one CPython loads.
    Invalid,
    /// The opcode budget was used up.
    Budget,
}

pub(crate) fn walk(source: &mut dyn Source, max_opcodes: u64) -> io::Result<Walk> {
    let mut reader = Reader::new(source);
    let mut walker = Walker::default();
    let mut opcodes = 0;
    walker.walk.end = loop {
        if reader.remaining() == 0 {
            break WalkEnd::EndOfInput;
        }
        if opcodes == max_opcodes {
            break WalkEnd::Budget;
        }
        opcodes += 1;
        match walker.step(&mut reader) {
            Ok(()) => {}
            Err(Fault::Truncated) => break WalkEnd::Truncated,
            Err(Fault::Invalid) if walker.walk.complete_pickles > 0 => {
                break WalkEnd::TrailingBytes;
            }
            Err(Fault::Invalid) => break WalkEnd::Invalid,
            Err(Fault::Io(error)) => return Err(error),
        }
    };
    Ok(walker.walk)
}

/// The depth of CPython's unpickling stack and where its marks are.
#[derive(Default)]
struct Stack {
    /// Never below the innermost mark.
    depth: u64,
    marks: Vec<u64>,
}

impl Stack {
    /// The items above the innermost mark: what an opcode may take.
    fn available(&self) -> u64 {
        self.depth - self.marks.last().copied().unwrap_or(0)
    }

    fn require(&self, count: u64) -> Result<(), Fault> {
        if self.available() >= count {
            Ok(())
        } else {
            Err(Fault::Invalid)
        }
    }

    /// Take `taken` items and put `put` back.
    fn replace(&mut self, taken: u64, put: u64) -> Result<(), Fault> {
        self.require(taken)?;
        self.depth = self.depth - taken + put;
        Ok(())
    }

    fn push(&mut self) {
        self.depth += 1;
    }

    /// Drop the innermost mark and everything above it; how many items that was.
    fn pop_to_mark(&mut self) -> Result<u64, Fault> {
        let mark = self.marks.pop().ok_or(Fault::Invalid)?;
        let above = self.depth - mark;
        self.depth = mark;
        Ok(above)
    }
}

#[derive(Default)]
struct Walker {
    walk: Walk,
    stack: Stack,
    /// Whether the pickle being read has imported something.
    imported: bool,
    /// Where the last frame started in the pickle being read ends.
    frame_end: Option<u64>,
}

impl Walker {
    /// Read one instruction, and note whether that crossed a frame's end.
    fn step(&mut self, reader: &mut Reader<'_>) -> Result<(), Fault> {
        let at = reader.position();
        let frame_end = self.frame_end;
        let result = self.instruction(reader);
        // An input that ends inside a frame has not crossed its end.
        let len = reader.position() + reader.remaining();
        if let Some(end) = frame_end.filter(|&end| at < end && end <= len)
            && (matches!(result, Err(Fault::Truncated)) || reader.position() > end)
        {
            self.walk.crossed_frame.get_or_insert(at);
        }
        result
    }

    fn instruction(&mut self, reader: &mut Reader<'_>) -> Result<(), Fault> {
        let at = reader.position();
        let opcode = Opcode::from_byte(reader.u8()?).ok_or(Fault::Invalid)?;
        match argument(reader, opcode)? {
            Argument::Consumed => {}
            Argument::Protocol(protocol) => {
                if at == 0 {
                    self.walk.protocol = Some(protocol);
                }
            }
            Argument::Names(module, name) => self.check_names(&module, &name)?,
            Argument::CutNames(module, name) => {
                self.check_names(&module, &name)?;
                // It imports, then calls with what is above the mark.
                self.import_by_name(at);
                if !self.stack.marks.is_empty() {
                    self.call(at);
                }
                return Err(Fault::Truncated);
            }
            Argument::Frame(length) => self.enter_frame(at, reader, length),
        }
        if opcode == Opcode::Inst && self.stack.marks.is_empty() {
            // `pickle.py` has imported by the time it finds no mark. Text reads
            // like this too, unless a `STOP` follows.
            self.import_by_name(at);
            self.walk.completed_import |= reader.remaining() > 0 && reader.u8()? == b'.';
            return Err(Fault::Invalid);
        }
        self.apply(opcode, at)
    }

    /// Older protocols are also what ordinary text looks like, so there a name
    /// has to be an identifier.
    fn check_names(&self, module: &[u8], name: &[u8]) -> Result<(), Fault> {
        let binary = matches!(self.walk.protocol, Some(2..));
        if binary || (is_dotted_identifier(module) && is_dotted_identifier(name)) {
            Ok(())
        } else {
            Err(Fault::Invalid)
        }
    }

    /// The reader is just past the length of the frame that starts at `at`.
    fn enter_frame(&mut self, at: u64, reader: &Reader<'_>, length: u64) {
        let start = reader.position();
        let end = start.saturating_add(length);
        // A frame inside another one reads across the outer one's end.
        let len = start + reader.remaining();
        if self
            .frame_end
            .is_some_and(|outer| start < outer && outer <= len && end > outer)
        {
            self.walk.crossed_frame.get_or_insert(at);
        }
        self.frame_end = Some(end);
    }

    /// The stack effect of `opcode`, as `_pickle.c` has it. A reference counts
    /// only once its stack requirement is met.
    fn apply(&mut self, opcode: Opcode, at: u64) -> Result<(), Fault> {
        use Opcode as Op;
        let stack = &mut self.stack;
        match opcode {
            Op::Proto | Op::Frame => {}
            Op::None
            | Op::NewTrue
            | Op::NewFalse
            | Op::Int
            | Op::BinInt
            | Op::BinInt1
            | Op::BinInt2
            | Op::Long
            | Op::Long1
            | Op::Long4
            | Op::Float
            | Op::BinFloat
            | Op::String
            | Op::BinString
            | Op::ShortBinString
            | Op::BinBytes
            | Op::ShortBinBytes
            | Op::BinBytes8
            | Op::ByteArray8
            | Op::NextBuffer
            | Op::Unicode
            | Op::BinUnicode
            | Op::ShortBinUnicode
            | Op::BinUnicode8
            | Op::EmptyTuple
            | Op::EmptyList
            | Op::EmptyDict
            | Op::EmptySet
            | Op::Get
            | Op::BinGet
            | Op::LongBinGet => stack.push(),
            Op::ReadonlyBuffer | Op::Put | Op::BinPut | Op::LongBinPut | Op::Memoize => {
                stack.require(1)?;
            }
            Op::Dup => {
                stack.require(1)?;
                stack.push();
            }
            Op::Mark => stack.marks.push(stack.depth),
            // With nothing above the mark, `POP` takes the mark itself.
            Op::Pop if stack.marks.last() == Some(&stack.depth) => {
                stack.marks.pop();
            }
            Op::Pop => stack.replace(1, 0)?,
            Op::PopMark => {
                stack.pop_to_mark()?;
            }
            Op::Tuple1 => stack.replace(1, 1)?,
            Op::Tuple2 => stack.replace(2, 1)?,
            Op::Tuple3 => stack.replace(3, 1)?,
            Op::Tuple | Op::List | Op::FrozenSet => {
                stack.pop_to_mark()?;
                stack.push();
            }
            Op::Dict => {
                if stack.pop_to_mark()? % 2 != 0 {
                    return Err(Fault::Invalid);
                }
                stack.push();
            }
            Op::Append | Op::Build => stack.replace(2, 1)?,
            Op::SetItem => stack.replace(3, 1)?,
            Op::Appends | Op::AddItems => {
                stack.pop_to_mark()?;
                // The container that takes them.
                stack.require(1)?;
            }
            Op::SetItems => {
                let items = stack.pop_to_mark()?;
                stack.require(1)?;
                if items % 2 != 0 {
                    return Err(Fault::Invalid);
                }
            }
            Op::Global => {
                stack.push();
                self.import_by_name(at);
            }
            Op::Ext1 | Op::Ext2 | Op::Ext4 => {
                stack.push();
                self.import(at);
            }
            Op::StackGlobal => {
                stack.replace(2, 1)?;
                self.import_by_name(at);
            }
            Op::Reduce | Op::NewObj => {
                stack.replace(2, 1)?;
                self.call(at);
            }
            Op::NewObjEx => {
                stack.replace(3, 1)?;
                self.call(at);
            }
            Op::Obj => {
                // The class is the first item above the mark.
                if stack.pop_to_mark()? == 0 {
                    return Err(Fault::Invalid);
                }
                stack.push();
                self.call(at);
            }
            Op::Inst => {
                stack.pop_to_mark()?;
                stack.push();
                self.import_by_name(at);
                self.call(at);
            }
            Op::PersId => {
                stack.push();
                self.persistent_load(at);
            }
            Op::BinPersId => {
                stack.replace(1, 1)?;
                self.persistent_load(at);
            }
            Op::Stop => {
                stack.require(1)?;
                *stack = Stack::default();
                self.frame_end = None;
                self.walk.complete_pickles += 1;
                self.walk.completed_import |= std::mem::take(&mut self.imported);
            }
        }
        Ok(())
    }

    fn import(&mut self, at: u64) {
        self.imported = true;
        self.walk.imports += 1;
        self.walk.first_reference.get_or_insert(at);
    }

    fn import_by_name(&mut self, at: u64) {
        self.import(at);
        self.walk.first_import_or_call.get_or_insert(at);
    }

    fn call(&mut self, at: u64) {
        self.walk.calls += 1;
        self.walk.first_reference.get_or_insert(at);
        self.walk.first_import_or_call.get_or_insert(at);
    }

    fn persistent_load(&mut self, at: u64) {
        self.walk.persistent_loads += 1;
        self.walk.first_reference.get_or_insert(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walked(mut bytes: &[u8]) -> Walk {
        walk(&mut bytes, 1_000).unwrap()
    }

    /// Whether CPython's C unpickler loads each of these (with `find_class` and
    /// `persistent_load` stubbed out). Where it does not, the reason is the
    /// stack, a mark or an argument, which the walk checks too.
    const CPYTHON_STACK_EFFECTS: &[(&[u8], bool)] = &[
        (b"N.", true),
        (b".", false),
        (b"(N.", true),
        (b"N(.", false),
        (b"N(0.", true),
        (b"(0.", false),
        (b"0.", false),
        (b"N0.", false),
        (b"(1N.", true),
        (b"1N.", false),
        (b"N(2.", false),
        (b"N2.", true),
        (b"(Nt.", true),
        (b"t.", false),
        (b"(t.", true),
        (b"N\x85.", true),
        (b"(\x85.", false),
        (b"N(N\x86.", false),
        (b"NN\x86.", true),
        (b"NNN\x87.", true),
        (b"NN\x87.", false),
        (b").", true),
        (b"(l.", true),
        (b"l.", false),
        (b"(d.", true),
        (b"(Nd.", false),
        (b"(NNd.", true),
        (b"]Na.", true),
        (b"]a.", false),
        (b"N(Na.", false),
        (b"](e.", true),
        (b"](NNe.", true),
        (b"(e.", false),
        (b"]e.", false),
        (b"(NNe.", false),
        (b"}NNs.", true),
        (b"NNs.", false),
        (b"}(u.", true),
        (b"}(NNu.", true),
        (b"}(Nu.", false),
        (b"(u.", false),
        (b"}(NNNNu.", true),
        (b"\x8f(\x90.", true),
        (b"\x8f(N\x90.", true),
        (b"(N\x90.", false),
        (b"(\x91.", true),
        (b"\x91.", false),
        (b"(cos\nx\no.", true),
        (b"(o.", false),
        (b"o.", false),
        (b"(ios\nx\n.", true),
        (b"ios\nx\n.", false),
        (b"cos\nx\n)\x81.", true),
        (b")\x81.", false),
        (b"cos\nx\n)}\x92.", true),
        (b")}\x92.", false),
        (b"cos\nx\n)R.", true),
        (b")R.", false),
        (b"(cos\nx\n)R.", true),
        (b"cos\nx\n()R.", false),
        (b"cos\nx\n.", true),
        (b"\x8c\x01a\x8c\x01b\x93.", true),
        (b"\x8c\x01a\x93.", false),
        (b"Nb.", false),
        (b"NNb.", true),
        (b"N(Nb.", false),
        (b"P1\n.", true),
        (b"NQ.", true),
        (b"Q.", false),
        (b"Nq\x00h\x00.", true),
        (b"Np0\ng0\n.", true),
        (b"p0\nN.", false),
        (b"q\x00N.", false),
        (b"r\x00\x00\x00\x00N.", false),
        (b"\x94N.", false),
        (b"N\x94.", true),
        (b"N(\x94.", false),
        (b"N(Nq\x001.", true),
        (b"\x98.", false),
        // Arguments written as lines.
        (b"I1\x00junk\n.", true),
        (b"I 12 \n.", true),
        (b"I1_000\n.", true),
        (b"I\n.", false),
        (b"L12L\n.", true),
        (b"F1.5\n.", true),
        // `INT` and `LONG` are read in base 0 up to CPython 3.12.
        (b"I0x1\n.", true),
        (b"I0o7\n.", true),
        (b"I0b1\n.", true),
        (b"I-0X1f\n.", true),
        (b"L0x1L\n.", true),
        (b"I0x\n.", false),
        (b"I0x1L\n.", false),
        (b"Np0x0\n.", false),
        (b"Ng0x0\n.", false),
        // glibc's `strtol` reads a line that starts with NUL as 0.
        (b"I\x00\n.", true),
        (b"I\x00junk\n.", true),
        (b"I \x00\n.", false),
        (b"L\x00\n.", false),
        (b"S'a'\n.", true),
        (b"S'a\n.", false),
    ];

    #[test]
    fn stack_effects_follow_cpython() {
        for &(bytes, loads) in CPYTHON_STACK_EFFECTS {
            let walk = walked(bytes);
            let expected = if loads {
                (WalkEnd::EndOfInput, 1)
            } else {
                (WalkEnd::Invalid, 0)
            };
            let text = String::from_utf8_lossy(bytes).escape_debug().to_string();
            assert_eq!((walk.end, walk.complete_pickles), expected, "{text}");
        }
    }

    /// Every argument shape, with the bytes CPython consumes for it.
    #[test]
    fn every_argument_shape_is_consumed() {
        let one = b"\x01\x00\x00\x00\x00\x00\x00\x00";
        let pieces: &[&[u8]] = &[
            b"\x80\x05\x95\0\0\0\0\0\0\0\0(",
            b"NJ\x01\x02\x03\x04K\x07M\x01\x02I123\nL123L\n\x8a\x01\x05\x8b\x01\0\0\0\x05",
            b"F1.5\nG\0\0\0\0\0\0\0\0C\x01xB\x01\0\0\0x\x8e",
            one,
            b"x\x96",
            one,
            b"xU\x01xT\x01\0\0\0xS'x'\nVx\n\x8c\x01xX\x01\0\0\0x\x8d",
            one,
            b"x)]}\x8f\x88\x89q\0r\x01\0\0\0p2\n\x94h\0j\x01\0\0\0g2\n",
            b"\x82\x01\x83\x02\0\x84\x03\0\0\0\x97\x98201N.",
        ];
        let bytes = pieces.concat();
        assert_eq!(bytes.len(), 166);
        let walk = walked(&bytes);
        assert_eq!((walk.end, walk.complete_pickles), (WalkEnd::EndOfInput, 1));
        assert_eq!((walk.imports, walk.calls, walk.persistent_loads), (3, 0, 0));
        // Cut anywhere, it is never invalid.
        for length in 0..bytes.len() {
            let end = walked(&bytes[..length]).end;
            assert!(
                matches!(end, WalkEnd::EndOfInput | WalkEnd::Truncated),
                "{length}: {end:?}"
            );
        }
    }

    #[test]
    fn arguments_cpython_refuses_end_the_walk() {
        for bytes in [
            b"\x80\x06N." as &[u8],   // protocol 6
            b"T\xff\xff\xff\xffx.",   // negative BINSTRING length
            b"\x8b\xff\xff\xff\xff.", // negative LONG4 length
            b"\x82\x00.",             // extension code 0
            b"\x84\xff\xff\xff\xff.", // negative extension code
            b"Np-1\n.",               // negative PUT
            b"Ix\n.",                 // not a number
            b"Npx\n.",                // not a memo index
            b"g\n.",                  // no memo index
            b"L1L2\n.",               // `L` before the end
            b"F\n.",                  // no float
            b"P\xc3\xa9\n.",          // persistent id that is not ASCII
            b"c\nx\n.",               // no module
            b"cx\n\n.",               // no name
        ] {
            let walk = walked(bytes);
            let text = String::from_utf8_lossy(bytes).escape_debug().to_string();
            assert_eq!(walk.end, WalkEnd::Invalid, "{text}");
        }
    }

    #[test]
    fn references_are_counted_where_they_are_read() {
        // GLOBAL at 2, then a call, a persistent load and a STACK_GLOBAL.
        let walk = walked(b"\x80\x04cos\nsystem\n)RNQ\x8c\x01a\x8c\x01b\x93.");
        assert_eq!(walk.protocol, Some(4));
        assert_eq!((walk.imports, walk.calls, walk.persistent_loads), (2, 1, 1));
        assert_eq!(walk.first_reference, Some(2));
        assert!(walk.completed_import);
        assert_eq!(walk.complete_pickles, 1);
    }

    /// What a reader of the stream could be made to import or run: not an
    /// extension code, not a persistent id.
    #[test]
    fn the_first_import_by_name_or_call_is_told_apart() {
        // `EXT1`, `BINPERSID`.
        assert_eq!(walked(b"\x82\x01Q").first_import_or_call, None);
        // `EXT1`, `GLOBAL`.
        let walk = walked(b"\x82\x01cos\nsystem\n");
        assert_eq!(walk.first_reference, Some(0));
        assert_eq!(walk.first_import_or_call, Some(2));
        // A call of what is on the stack, and `STACK_GLOBAL`.
        assert_eq!(walked(b"NNR").first_import_or_call, Some(2));
        let walk = walked(b"\x8c\x01a\x8c\x01b\x93");
        assert_eq!(walk.first_import_or_call, Some(6));
    }

    #[test]
    fn nothing_after_an_underflow_counts() {
        let walk = walked(b"0cos\nsystem\n)R.");
        assert_eq!(walk.end, WalkEnd::Invalid);
        assert_eq!((walk.imports, walk.calls), (0, 0));
        assert_eq!(walk.first_reference, None);
    }

    #[test]
    fn each_pickle_starts_with_an_empty_stack() {
        let walk = walked(b"N.N.");
        assert_eq!((walk.end, walk.complete_pickles), (WalkEnd::EndOfInput, 2));
        let walk = walked(b"N..");
        assert_eq!(
            (walk.end, walk.complete_pickles),
            (WalkEnd::TrailingBytes, 1)
        );
        let walk = walked(b"N.\xff");
        assert_eq!(walk.end, WalkEnd::TrailingBytes);
        // An import in a pickle that does not reach `STOP` is not a completed one.
        let walk = walked(b"N.cos\nsystem\n\xff");
        assert_eq!((walk.imports, walk.completed_import), (1, false));
    }

    #[test]
    fn a_cut_argument_is_truncated() {
        for bytes in [
            b"\x80\x02B\xff\xff\xff\x7f" as &[u8],
            b"\x8d\xff\xff\xff\xff\xff\xff\xff\xffx",
            b"cos\nsys",
            b"J\x01",
            b"\x80",
        ] {
            assert_eq!(walked(bytes).end, WalkEnd::Truncated);
        }
    }

    #[test]
    fn the_walk_stops_at_its_budget() {
        let mut bytes: &[u8] = b"NNNNNNNNNN.";
        assert_eq!(walk(&mut bytes, 5).unwrap().end, WalkEnd::Budget);
        let mut bytes: &[u8] = b"NNNN.";
        assert_eq!(walk(&mut bytes, 5).unwrap().end, WalkEnd::EndOfInput);
    }

    /// Protocols 0 and 1 take only identifiers as names; from protocol 2 on,
    /// any name counts.
    #[test]
    fn older_protocols_stop_at_a_name_that_is_no_identifier() {
        let walk = walked(b"cfoo bar\nx\n)R.");
        assert_eq!(
            (walk.end, walk.imports, walk.calls),
            (WalkEnd::Invalid, 0, 0)
        );
        let walk = walked(b"\x80\x02cfoo bar\nx\n)R.");
        assert_eq!(
            (walk.end, walk.imports, walk.calls),
            (WalkEnd::EndOfInput, 1, 1)
        );
        // What ran before the bad name still counts.
        let walk = walked(b"cos\nsystem\n)Rcfoo bar\nx\n.");
        assert_eq!((walk.imports, walk.calls), (1, 1));
    }
}
