//! Whether bytes are an ONNX `ModelProto`. Only the signature: the graph is
//! analyzed in a later delivery step.
//!
//! The fields are read as protobuf reads them, which is what a consumer does:
//! one it does not know, or meets with another wire type, is skipped, and of
//! two `ir_version`s the last counts. Text passes much of that too, so only a
//! plausible `ir_version` together with a `graph` claims a file that holds
//! anything a `ModelProto` does not.

use std::io;

use crate::source::{Reader, Source};

const VARINT: u64 = 0;
const FIXED64: u64 = 1;
const DELIMITED: u64 = 2;
const START_GROUP: u64 = 3;
const END_GROUP: u64 = 4;
const FIXED32: u64 = 5;

const IR_VERSION: u64 = 1;
const GRAPH: u64 = 7;

/// The deepest nesting of groups that protobuf parses.
const GROUP_DEPTH: usize = 100;
/// The shortest graph whose length takes two bytes.
const LONG_GRAPH: u64 = 128;

/// Whether the input is claimed: every field is well formed, `ir_version` is
/// plausible and there is a `graph`. A file that is cut, or longer than the
/// `budget` of fields, needs less, but never nothing: see the last arms.
pub(crate) fn matches(source: &mut dyn Source, budget: u64) -> io::Result<bool> {
    let mut fields = Fields {
        reader: Reader::new(source),
        left: budget,
    };
    let mut model = Model::default();
    let stop = match fields.model(&mut model) {
        Ok(()) => None,
        Err(Stop::Malformed) => return Ok(false),
        Err(Stop::Io(error)) => return Err(error),
        Err(stop) => Some(stop),
    };
    if model
        .ir_version
        .is_some_and(|version| !(1..=32).contains(&version))
    {
        return Ok(false);
    }
    Ok(match (stop, model.ir_version, model.graph) {
        (_, Some(_), Some(_)) => true,
        // Read to its end, it lacks one of the two.
        (None, ..) => false,
        // Cut or out of fields, one of the two is enough, if nothing else was
        // met. Running out alone is no evidence: a run of one byte, which
        // padding is, walks as fields for as long as any are walked.
        // A serializer writes `ir_version` once, and alone it has to look so.
        (_, Some(_), None) => !model.skipped && !model.versioned_again,
        // `:` is the graph's tag, so a line of text is a short cut graph.
        (_, None, Some(graph)) => !model.skipped && graph.long && graph.known_start,
        (_, None, None) => false,
    })
}

/// What was met among the fields of a `ModelProto`.
#[derive(Default)]
struct Model {
    ir_version: Option<u64>,
    /// Whether `ir_version` was met more than once.
    versioned_again: bool,
    /// The last `graph`.
    graph: Option<Graph>,
    /// Whether a field was met that a `ModelProto` does not have, or with
    /// another wire type.
    skipped: bool,
}

#[derive(Clone, Copy)]
struct Graph {
    /// Whether its length takes more than one byte.
    long: bool,
    /// Whether its first field is one of `GraphProto`, where one is there.
    known_start: bool,
}

/// Why a message is not read to its end.
enum Stop {
    /// It is not a protobuf message.
    Malformed,
    /// The input ends inside it.
    Cut,
    /// The fields that are walked are used up.
    Budget,
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The fields of a message. Each `end` is where the message they belong to
/// ends, which can be past the end of the input.
struct Fields<'a> {
    reader: Reader<'a>,
    /// How many more are walked.
    left: u64,
}

impl Fields<'_> {
    fn model(&mut self, model: &mut Model) -> Result<(), Stop> {
        const TOP: u64 = u64::MAX;
        while self.reader.remaining() > 0 {
            match self.tag(TOP)? {
                (IR_VERSION, VARINT) => {
                    model.versioned_again |= model.ir_version.is_some();
                    model.ir_version = Some(self.varint(TOP)?);
                }
                (GRAPH, DELIMITED) => {
                    let length = self.varint(TOP)?;
                    let graph = model.graph.insert(Graph {
                        long: length >= LONG_GRAPH,
                        known_start: true,
                    });
                    self.graph(length, &mut graph.known_start)?;
                }
                (number, wire) => {
                    model.skipped |= !is_other_model_field(number, wire);
                    self.value(number, wire, TOP)?;
                }
            }
        }
        Ok(())
    }

    /// Walk the fields of a graph of `length` bytes, and clear `known_start`
    /// when the first is none of `GraphProto`'s.
    fn graph(&mut self, length: u64, known_start: &mut bool) -> Result<(), Stop> {
        let end = self.reader.position().saturating_add(length);
        let mut first = true;
        while self.reader.position() < end {
            if self.reader.remaining() == 0 {
                return Err(Stop::Cut);
            }
            let (number, wire) = self.tag(end)?;
            if std::mem::take(&mut first) {
                *known_start = wire == DELIMITED && matches!(number, 1 | 2 | 5 | 10..=16);
            }
            self.value(number, wire, end)?;
        }
        Ok(())
    }

    /// The field number and wire type of the next field.
    fn tag(&mut self, end: u64) -> Result<(u64, u64), Stop> {
        self.left = self.left.checked_sub(1).ok_or(Stop::Budget)?;
        let tag = self.varint(end)?;
        let (number, wire) = (tag >> 3, tag & 7);
        if number == 0 {
            return Err(Stop::Malformed);
        }
        Ok((number, wire))
    }

    /// Move past the value of a field, with the fields inside a group.
    fn value(&mut self, mut number: u64, mut wire: u64, end: u64) -> Result<(), Stop> {
        let mut groups = Vec::new();
        loop {
            match wire {
                VARINT => {
                    self.varint(end)?;
                }
                FIXED64 => self.skip(8, end)?,
                DELIMITED => {
                    let length = self.varint(end)?;
                    self.skip(length, end)?;
                }
                START_GROUP if groups.len() < GROUP_DEPTH => groups.push(number),
                END_GROUP if groups.pop() == Some(number) => {}
                FIXED32 => self.skip(4, end)?,
                _ => return Err(Stop::Malformed),
            }
            if groups.is_empty() {
                return Ok(());
            }
            (number, wire) = self.tag(end)?;
        }
    }

    /// A varint, of at most the ten bytes a 64-bit value takes.
    fn varint(&mut self, end: u64) -> Result<u64, Stop> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            self.room(1, end)?;
            let byte = self.reader.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(Stop::Malformed)
    }

    /// That the next `count` bytes are in the message and in the input.
    fn room(&self, count: u64, end: u64) -> Result<(), Stop> {
        if count > end.saturating_sub(self.reader.position()) {
            Err(Stop::Malformed)
        } else if count > self.reader.remaining() {
            Err(Stop::Cut)
        } else {
            Ok(())
        }
    }

    fn skip(&mut self, count: u64, end: u64) -> Result<(), Stop> {
        self.room(count, end)?;
        Ok(self.reader.skip(count)?)
    }
}

/// The fields of `ModelProto` besides `ir_version` and `graph`, with their wire
/// types.
fn is_other_model_field(number: u64, wire: u64) -> bool {
    match number {
        5 => wire == VARINT,
        2..=4 | 6 | 8 | 14 | 20 | 25 | 26 => wire == DELIMITED,
        _ => false,
    }
}
