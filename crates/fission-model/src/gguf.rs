//! GGUF analysis: the header, the metadata, the tensor table and where the
//! tensor data lies. Written from the format description of ggml (`gguf.md`)
//! and from what llama.cpp's reader requires. Tensor data is not read.
//!
//! The header is read in file order with one pass. Every length and count is
//! checked against the bytes that are left before anything is read or kept.

use std::io;

use crate::limits::{
    ARRAY_ELEMENTS, CLASSIFIED_NAME_BYTES, GGUF_RECORDS, METADATA_ENTRIES, NESTING_DEPTH,
    PRINTED_STRING_BYTES, STORED_STRING_BYTES, TENSOR_RANK, TENSORS,
};
use crate::names::Names;
use crate::report::{Location, Metadata, ReportBuilder, Severity, Tensor};
use crate::source::{ByteOrder, Reader, Source};

use self::template::Construct;
use self::types::{Scalar, ValueType, tensor_type};

mod template;
#[cfg(test)]
mod tests;
mod types;

const DEFAULT_ALIGNMENT: u64 = 32;
const ALIGNMENT_KEY: &[u8] = b"general.alignment";
const TEMPLATE_KEY: &[u8] = b"tokenizer.chat_template";
/// The fewest bytes a metadata entry takes: an empty key, a type and a byte.
const ENTRY_BYTES: u64 = 13;
/// The fewest bytes a tensor description takes: an empty name, no dimensions,
/// a type and an offset.
const TENSOR_BYTES: u64 = 24;
/// The elements of an array that are shown.
const PREVIEW_ELEMENTS: u64 = 8;
/// The bytes of one string element that are shown.
const PREVIEW_ELEMENT_BYTES: usize = 64;
/// The bytes of a name that a message quotes.
const QUOTED_BYTES: usize = 128;

pub(crate) fn analyze(source: &mut dyn Source, builder: &mut ReportBuilder) -> io::Result<()> {
    let mut parser = Parser {
        size: source.len(),
        reader: Reader::new(source),
        order: ByteOrder::Little,
        records: 0,
        builder,
    };
    match parser.file() {
        Ok(()) | Err(Stop::Reported) => Ok(()),
        Err(Stop::Cut) => {
            let at = parser.reader.position();
            parser.warn("gguf-truncated", "the file ends inside the header", at);
            parser.builder.incomplete("the file ends inside the header");
            Ok(())
        }
        Err(Stop::Io(error)) => Err(error),
    }
}

/// Why the header is not read further.
enum Stop {
    /// The file ends inside it.
    Cut,
    /// A finding says why.
    Reported,
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Cut
        } else {
            Self::Io(error)
        }
    }
}

/// A string of the file.
struct Text {
    /// All of it, or the start of one that is too long to keep.
    bytes: Vec<u8>,
    /// Its length in the file.
    length: u64,
}

impl Text {
    fn is_whole(&self) -> bool {
        u64::try_from(self.bytes.len()) == Ok(self.length)
    }

    fn lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }
}

/// A metadata value, as it is shown.
struct Value {
    kind: String,
    text: String,
    /// The number of elements of an array.
    count: Option<u64>,
    truncated: bool,
    /// The number, when the value is a `u32`.
    u32: Option<u32>,
}

/// The start of an array, as it is shown.
#[derive(Default)]
struct Preview {
    elements: Vec<String>,
    clipped: bool,
}

impl Preview {
    fn quoted(&mut self, text: &Text) {
        let lossy = text.lossy();
        let shown = clip(&lossy, PREVIEW_ELEMENT_BYTES);
        self.clipped |= shown.len() < lossy.len() || !text.is_whole();
        self.elements.push(format!("\"{shown}\""));
    }

    /// The preview of an array of `count` elements, and whether it leaves
    /// anything out.
    fn finish(self, count: u64) -> (String, bool) {
        let more = u64::try_from(self.elements.len()).is_ok_and(|shown| shown < count);
        let mut text = self.elements.join(", ");
        if more {
            text.push_str(", ...");
        }
        (format!("[{text}]"), more || self.clipped)
    }
}

/// What the metadata says about the rest of the file.
struct Header {
    keys: Names,
    alignment_seen: bool,
    /// `None` when the file gives one that cannot be used.
    alignment: Option<u64>,
}

/// Where one tensor's data is said to be.
struct Laid {
    name: String,
    /// The offset of its description in the file.
    at: u64,
    /// The offset of its data from the start of the data.
    offset: u64,
    /// `None` when its size is not known.
    bytes: Option<u64>,
}

struct Parser<'a, 'b> {
    size: u64,
    reader: Reader<'a>,
    order: ByteOrder,
    /// The entries, tensors, strings and arrays read so far.
    records: u64,
    builder: &'b mut ReportBuilder,
}

impl Parser<'_, '_> {
    fn warn(&mut self, id: &'static str, message: &str, offset: u64) {
        let location = Location {
            member: None,
            offset: Some(offset),
        };
        self.builder
            .finding(id, Severity::Warning, message, Some(location));
    }

    /// A limit was reached, so part of the file is not analyzed.
    fn limit(&mut self, reason: &str, offset: u64) {
        self.warn("gguf-limit", reason, offset);
        self.builder.incomplete(reason);
    }

    /// Count one more record to read. A sparse file can declare them without
    /// end, and each takes time however little it holds.
    fn record(&mut self) -> Result<(), Stop> {
        self.records += 1;
        if self.records <= GGUF_RECORDS {
            return Ok(());
        }
        let at = self.reader.position();
        self.limit("more than 10,000,000 records are not read", at);
        Err(Stop::Reported)
    }

    fn too_many(&mut self, offset: u64) -> Stop {
        self.warn(
            "gguf-count-exceeds-file",
            "a count is larger than the rest of the file can hold",
            offset,
        );
        self.builder
            .incomplete("the header declares more than the file holds");
        Stop::Reported
    }

    fn file(&mut self) -> Result<(), Stop> {
        // The magic, which the signature has read.
        self.reader.skip(4)?;
        let raw = self.reader.u32(ByteOrder::Little)?;
        // A big-endian version reads as a multiple of 65,536.
        let (order, version) = if raw & 0xffff == 0 {
            (ByteOrder::Big, raw.swap_bytes())
        } else {
            (ByteOrder::Little, raw)
        };
        self.order = order;
        let container = self.builder.container();
        container.version = Some(version);
        container.byte_order = Some(match order {
            ByteOrder::Little => "little",
            ByteOrder::Big => "big",
        });
        match version {
            2 | 3 => {}
            1 => {
                self.builder
                    .incomplete("GGUF version 1 is identified but not analyzed");
                return Ok(());
            }
            _ => {
                self.builder.incomplete("this GGUF version is not analyzed");
                return Ok(());
            }
        }
        let tensors = self.count(TENSOR_BYTES)?;
        let entries = self.count(ENTRY_BYTES)?;
        let header = self.entries(entries)?;
        let laid = self.tensors(tensors)?;
        self.data(tensors, &laid, header.alignment);
        Ok(())
    }

    /// A count of things that take at least `each` bytes. The field is signed:
    /// a negative count reads as one that no file can hold.
    fn count(&mut self, each: u64) -> Result<u64, Stop> {
        let at = self.reader.position();
        let count = self.reader.u64(self.order)?;
        if count > self.reader.remaining() / each {
            return Err(self.too_many(at));
        }
        Ok(count)
    }

    fn string(&mut self) -> Result<Text, Stop> {
        let at = self.reader.position();
        let length = self.reader.u64(self.order)?;
        if length > self.reader.remaining() {
            return Err(Stop::Cut);
        }
        let kept = if length <= STORED_STRING_BYTES {
            length
        } else {
            PRINTED_STRING_BYTES as u64
        };
        let bytes = self.reader.bytes(kept)?;
        self.reader.skip(length - kept)?;
        if kept < length {
            self.limit("a string is longer than the 16 MiB that is kept", at);
        } else if std::str::from_utf8(&bytes).is_err() {
            self.warn("gguf-bad-string", "a string is not UTF-8", at);
        }
        Ok(Text { bytes, length })
    }

    fn skip_string(&mut self) -> Result<(), Stop> {
        let length = self.reader.u64(self.order)?;
        self.reader.skip(length)?;
        Ok(())
    }

    fn value_type(&mut self, at: u64) -> Result<ValueType, Stop> {
        let code = self.reader.u32(self.order)? as i32;
        ValueType::from_code(code).ok_or_else(|| {
            let message = format!("{code} is not the type of a metadata value");
            self.warn("gguf-bad-value-type", &message, at);
            self.builder
                .incomplete("the header has a value type that does not exist");
            Stop::Reported
        })
    }

    fn entries(&mut self, count: u64) -> Result<Header, Stop> {
        let mut header = Header {
            keys: Names::default(),
            alignment_seen: false,
            alignment: Some(DEFAULT_ALIGNMENT),
        };
        for index in 0..count {
            self.record()?;
            self.entry(index, &mut header)?;
        }
        Ok(header)
    }

    fn entry(&mut self, index: u64, header: &mut Header) -> Result<(), Stop> {
        let at = self.reader.position();
        let key = self.string()?;
        let name = key.lossy();
        let value_type = self.value_type(at)?;
        let template = key.bytes.starts_with(TEMPLATE_KEY).then_some(&*name);
        let value = match value_type {
            ValueType::Scalar(scalar) => {
                let (text, u32) = self.scalar(scalar)?;
                Value {
                    kind: scalar.name().to_string(),
                    text,
                    count: None,
                    truncated: false,
                    u32,
                }
            }
            ValueType::String => {
                let value_at = self.reader.position();
                let text = self.string()?;
                self.read_template(template, &text, value_at);
                Value {
                    kind: value_type.name().to_string(),
                    truncated: !text.is_whole(),
                    text: text.lossy().into_owned(),
                    count: None,
                    u32: None,
                }
            }
            ValueType::Array => self.array(1, template)?,
        };

        if index == METADATA_ENTRIES {
            self.limit("keys past the first 1,000,000 are not compared", at);
        }
        if index < METADATA_ENTRIES {
            if key.length > CLASSIFIED_NAME_BYTES as u64 {
                self.limit("a key is longer than the 4 KiB that is classified", at);
            }
            if key.is_whole() && !header.keys.insert(&key.bytes) {
                let message = format!("the key \"{}\" is used twice", clip(&name, QUOTED_BYTES));
                self.warn("gguf-duplicate-key", &message, at);
            }
        }
        // The first one counts, as in llama.cpp.
        if key.bytes == ALIGNMENT_KEY && !header.alignment_seen {
            header.alignment_seen = true;
            header.alignment = value
                .u32
                .map(u64::from)
                .filter(|alignment| alignment.is_power_of_two());
            if header.alignment.is_none() {
                self.warn(
                    "gguf-bad-alignment",
                    "general.alignment is not a u32 that is a power of two",
                    at,
                );
                self.builder
                    .incomplete("the tensor data cannot be placed without its alignment");
            }
        }
        self.builder.metadata(&Metadata {
            key: &name,
            kind: &value.kind,
            value: &value.text,
            count: value.count,
            truncated: value.truncated || !key.is_whole(),
        });
        Ok(())
    }

    /// The text of one value, and the number when it is a `u32`.
    fn scalar(&mut self, scalar: Scalar) -> Result<(String, Option<u32>), Stop> {
        let order = self.order;
        let reader = &mut self.reader;
        let text = match scalar {
            Scalar::U8 => reader.u8()?.to_string(),
            Scalar::I8 => (reader.u8()? as i8).to_string(),
            Scalar::Bool => (reader.u8()? != 0).to_string(),
            Scalar::U16 => reader.u16(order)?.to_string(),
            Scalar::I16 => (reader.u16(order)? as i16).to_string(),
            Scalar::U32 => {
                let number = reader.u32(order)?;
                return Ok((number.to_string(), Some(number)));
            }
            Scalar::I32 => (reader.u32(order)? as i32).to_string(),
            Scalar::F32 => f32::from_bits(reader.u32(order)?).to_string(),
            Scalar::U64 => reader.u64(order)?.to_string(),
            Scalar::I64 => (reader.u64(order)? as i64).to_string(),
            Scalar::F64 => f64::from_bits(reader.u64(order)?).to_string(),
        };
        Ok((text, None))
    }

    /// An array after its type code. `depth` is 1 for the value of an entry.
    fn array(&mut self, depth: u32, template: Option<&str>) -> Result<Value, Stop> {
        let at = self.reader.position();
        let element = self.value_type(at)?;
        let count = self.reader.u64(self.order)?;
        if count > self.reader.remaining() / element.min_size() {
            return Err(self.too_many(at));
        }
        if count > ARRAY_ELEMENTS {
            self.limit("an array has more than 1,000,000 elements", at);
        }
        let mut preview = Preview::default();
        match element {
            ValueType::Scalar(scalar) => {
                let shown = count.min(PREVIEW_ELEMENTS);
                for _ in 0..shown {
                    let (text, _) = self.scalar(scalar)?;
                    preview.elements.push(text);
                }
                // `count` fits in the file, so this does not overflow.
                self.reader.skip((count - shown) * scalar.size())?;
            }
            ValueType::String => {
                for index in 0..count {
                    self.record()?;
                    if index >= ARRAY_ELEMENTS {
                        self.skip_string()?;
                        continue;
                    }
                    let element_at = self.reader.position();
                    let text = self.string()?;
                    self.read_template(template, &text, element_at);
                    if index < PREVIEW_ELEMENTS {
                        preview.quoted(&text);
                    }
                }
            }
            ValueType::Array => {
                self.warn(
                    "gguf-nested-array",
                    "an array holds arrays, which llama.cpp does not load",
                    at,
                );
                if depth >= NESTING_DEPTH {
                    self.limit("arrays are nested more deeply than is followed", at);
                    return Err(Stop::Reported);
                }
                for index in 0..count {
                    self.record()?;
                    self.array(depth + 1, template)?;
                    if index < PREVIEW_ELEMENTS {
                        preview.elements.push("[...]".to_string());
                        preview.clipped = true;
                    }
                }
            }
        }
        let (text, truncated) = preview.finish(count);
        Ok(Value {
            kind: format!("array[{}]", element.name()),
            text,
            count: Some(count),
            truncated,
            u32: None,
        })
    }

    /// Lex a string that is a chat template, the value of the key `template`.
    fn read_template(&mut self, template: Option<&str>, text: &Text, at: u64) {
        // One that is not kept whole is already reported as past a limit.
        let Some(key) = template.filter(|_| text.is_whole()) else {
            return;
        };
        for hit in template::suspicious(&text.lossy()) {
            let what = match hit.construct {
                Construct::Underscore => {
                    "reads an attribute, subscript or dunder name that starts with an underscore"
                }
                Construct::Attr => "uses the attr filter or function",
                Construct::BuiltSubscript => "builds a subscript from parts",
            };
            let message = format!(
                "the chat template \"{}\" {what}: \"{}\"",
                clip(key, QUOTED_BYTES),
                clip(&hit.text, QUOTED_BYTES)
            );
            self.warn("chat-template-suspicious", &message, at);
        }
    }

    fn tensors(&mut self, count: u64) -> Result<Vec<Laid>, Stop> {
        let mut names = Names::default();
        let mut laid = Vec::new();
        for index in 0..count {
            self.record()?;
            if index == TENSORS {
                let at = self.reader.position();
                self.limit(
                    "tensors past the first 1,000,000 are not compared or placed",
                    at,
                );
            }
            let tensor = self.tensor((index < TENSORS).then_some(&mut names))?;
            if index < TENSORS {
                laid.push(tensor);
            }
        }
        Ok(laid)
    }

    /// One tensor description. `names` is given while names are compared.
    fn tensor(&mut self, names: Option<&mut Names>) -> Result<Laid, Stop> {
        let at = self.reader.position();
        let name = self.string()?;
        let rank = self.reader.u32(self.order)?;
        if rank > TENSOR_RANK {
            self.limit("a tensor has more than 32 dimensions", at);
            return Err(Stop::Reported);
        }
        let mut dims = Vec::new();
        for _ in 0..rank {
            dims.push(self.reader.u64(self.order)? as i64);
        }
        let code = self.reader.u32(self.order)? as i32;
        let offset = self.reader.u64(self.order)?;

        let text = name.lossy();
        let quoted = clip(&text, QUOTED_BYTES);
        if let Some(names) = names
            && name.is_whole()
            && !names.insert(&name.bytes)
        {
            let message = format!("the tensor name \"{quoted}\" is used twice");
            self.warn("gguf-duplicate-tensor", &message, at);
        }

        let kind = tensor_type(code);
        let dtype = kind.map_or_else(|| format!("type_{code}"), |kind| kind.name.to_string());
        if kind.is_none() {
            self.builder
                .incomplete("a tensor has a type this version does not know");
        }
        // `None` when a dimension is negative.
        let shape: Option<Vec<u64>> = dims.iter().map(|&dim| u64::try_from(dim).ok()).collect();
        let parameters = shape.as_deref().and_then(element_count);
        // A row is made of whole blocks.
        let row = shape
            .as_deref()
            .and_then(|shape| shape.first().copied())
            .unwrap_or(1);
        let bytes = kind.zip(parameters).and_then(|(kind, parameters)| {
            row.is_multiple_of(kind.elements)
                .then(|| (parameters / kind.elements).checked_mul(kind.bytes))?
        });
        if parameters.is_none() || (kind.is_some() && bytes.is_none()) {
            let message = format!(
                "tensor \"{quoted}\" has the dimensions {dims:?}, which no {dtype} tensor can have"
            );
            self.warn("gguf-bad-tensor", &message, at);
            self.builder.incomplete(
                "a tensor's size cannot be computed, so the data from it on is not checked",
            );
        }
        self.builder.tensor(&Tensor {
            name: &text,
            dtype: &dtype,
            known_dtype: kind.is_some(),
            shape: shape.as_deref().unwrap_or_default(),
            parameters,
            bytes,
            offset: Some(offset),
            truncated: !name.is_whole(),
        });
        Ok(Laid {
            name: quoted.to_string(),
            at,
            offset,
            bytes,
        })
    }

    /// Place the data after the header and check what each tensor says of it.
    fn data(&mut self, tensors: u64, laid: &[Laid], alignment: Option<u64>) {
        let header_end = self.reader.position();
        let container = self.builder.container();
        container.header_bytes = Some(header_end);
        container.alignment = alignment;
        let Some((alignment, start)) = alignment.and_then(|alignment| {
            Some((alignment, header_end.checked_next_multiple_of(alignment)?))
        }) else {
            return;
        };
        if tensors > 0 {
            container.data_offset = Some(start);
        }
        if tensors <= TENSORS {
            self.layout(laid, start, alignment);
        }
    }

    /// `start` is the offset of the data in the file.
    fn layout(&mut self, laid: &[Laid], start: u64, alignment: u64) {
        // llama.cpp requires each tensor to start where the padded ones before
        // it end. Unknown from the first tensor of unknown size on.
        let mut expected = Some(0_u64);
        // The end of the data that is furthest in.
        let mut data_end = Some(0_u64);
        let mut cut = false;
        for tensor in laid {
            if let Some(expected) = expected.filter(|&expected| expected != tensor.offset) {
                let message = format!(
                    "tensor \"{}\" is at offset {} of the data, where llama.cpp requires {expected}",
                    tensor.name, tensor.offset
                );
                self.warn("gguf-offset-layout", &message, tensor.at);
            }
            expected = expected.zip(tensor.bytes).and_then(|(expected, bytes)| {
                expected.checked_add(bytes.checked_next_multiple_of(alignment)?)
            });
            let end = tensor
                .bytes
                .and_then(|bytes| tensor.offset.checked_add(bytes));
            data_end = data_end.zip(end).map(|(data_end, end)| data_end.max(end));
            // A tensor of no bytes needs none of the file.
            let holds = |end: u64| start.checked_add(end).is_some_and(|end| end <= self.size);
            if tensor.bytes.is_some_and(|bytes| bytes > 0) && !end.is_some_and(holds) {
                let message = format!(
                    "the data of tensor \"{}\" ends past the end of the file",
                    tensor.name
                );
                self.warn("gguf-tensor-out-of-bounds", &message, tensor.at);
                cut = true;
            }
        }
        self.overlaps(laid);
        if cut {
            self.builder
                .incomplete("the file ends before the tensor data it describes");
            return;
        }
        // A writer may or may not pad after the last tensor.
        let allowed = data_end
            .and_then(|end| end.checked_next_multiple_of(alignment))
            .and_then(|end| start.checked_add(end));
        if let Some(allowed) = allowed.filter(|&allowed| self.size > allowed) {
            let message = format!("{} bytes follow the tensor data", self.size - allowed);
            self.warn("gguf-trailing-bytes", &message, allowed);
        }
    }

    fn overlaps(&mut self, laid: &[Laid]) {
        let mut ranges: Vec<(u64, u64, usize)> = laid
            .iter()
            .enumerate()
            .filter_map(|(index, tensor)| {
                let bytes = tensor.bytes.filter(|&bytes| bytes > 0)?;
                let end = tensor.offset.saturating_add(bytes);
                Some((tensor.offset, end, index))
            })
            .collect();
        ranges.sort_unstable();
        let mut reached = 0;
        for (offset, end, index) in ranges {
            if offset < reached {
                let tensor = &laid[index];
                let message = format!(
                    "tensor \"{}\" starts at offset {offset}, inside the data of another tensor",
                    tensor.name
                );
                self.warn("gguf-overlap", &message, tensor.at);
            }
            reached = reached.max(end);
        }
    }
}

/// The number of elements, as llama.cpp computes it: the product of the
/// dimensions, which has to stay an `i64` at every step.
fn element_count(shape: &[u64]) -> Option<u64> {
    let mut count = shape.first().copied().unwrap_or(1);
    for &dim in shape.iter().skip(1) {
        if dim > 1 && count > i64::MAX.unsigned_abs() / dim {
            return None;
        }
        count = count.checked_mul(dim)?;
    }
    Some(count)
}

/// The longest start of `text` that is at most `bytes` long.
fn clip(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes)]
}
