//! safetensors analysis: the JSON header and the data ranges it gives. Written
//! from the format description and from what the reference reader checks.
//! Tensor data is not read.
//!
//! The header is deserialized into what the format has, one entry at a time,
//! never into a generic JSON tree. What was read before an error stays in the
//! report.

use std::fmt;
use std::io;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::limits::{METADATA_ENTRIES, SAFETENSORS_HEADER_BYTES, TENSOR_RANK, TENSORS};
use crate::names::Names;
use crate::report::{Location, Metadata, ReportBuilder, Severity, Tensor};
use crate::source::{ByteOrder, Reader, Source};

#[cfg(test)]
mod tests;

/// The header's length comes first, in this many bytes.
const LENGTH_BYTES: u64 = 8;
const METADATA_KEY: &str = "__metadata__";
/// The bytes of a name that a message quotes.
const QUOTED_BYTES: usize = 128;

pub(crate) fn analyze(source: &mut dyn Source, builder: &mut ReportBuilder) -> io::Result<()> {
    let size = source.len();
    let mut reader = Reader::new(source);
    builder.container().byte_order = Some("little");
    if size < LENGTH_BYTES {
        warn(
            builder,
            "safetensors-bad-header",
            "the file ends inside the header's length",
            None,
        );
        builder.incomplete("the safetensors header is cut short");
        return Ok(());
    }
    let length = reader.u64(ByteOrder::Little)?;
    builder.container().header_bytes = Some(length);
    // The signature claims no longer header. This bounds what is read either way.
    if length > SAFETENSORS_HEADER_BYTES {
        warn(
            builder,
            "safetensors-header-limit",
            "the header is longer than the 100,000,000 bytes that are read",
            None,
        );
        builder.incomplete("the safetensors header is over the limit and was not read");
        return Ok(());
    }
    let available = size - LENGTH_BYTES;
    let cut = length > available;
    let header = reader.bytes(length.min(available))?;
    // Where the data is, is only known when the header is whole.
    let data = (!cut).then(|| Data {
        start: LENGTH_BYTES + length,
        length: available - length,
    });
    builder.container().data_offset = data.map(|data| data.start);

    let mut collector = Collector {
        builder,
        data,
        names: Names::default(),
        tensors: 0,
        metadata: 0,
        ranges: Vec::new(),
        every_range: true,
    };
    let parsed = parse(&header, &mut collector);
    let Collector {
        builder,
        ranges,
        every_range,
        ..
    } = collector;
    if cut {
        let message =
            format!("the header is {length} bytes and the file holds {available} of them");
        warn(builder, "safetensors-bad-header", &message, None);
        builder.incomplete("the safetensors header is cut short");
    } else if let Some(error) =
        undecodable(&header).or_else(|| parsed.err().map(|error| error.to_string()))
    {
        let message = format!("the header is not the JSON object the format describes: {error}");
        warn(builder, "safetensors-bad-header", &message, None);
        builder.incomplete("the safetensors header could not be read");
    } else if let Some(data) = data.filter(|_| every_range) {
        layout(builder, data, ranges);
    }
    Ok(())
}

fn warn(builder: &mut ReportBuilder, id: &'static str, message: &str, offset: Option<u64>) {
    let location = offset.map(|offset| Location {
        member: None,
        offset: Some(offset),
    });
    builder.finding(id, Severity::Warning, message, location);
}

/// Why the reference reader cannot decode `header`, which it does as a whole,
/// where the parser here decodes only the strings it keeps.
fn undecodable(header: &[u8]) -> Option<String> {
    if let Err(error) = std::str::from_utf8(header) {
        return Some(error.to_string());
    }
    has_unpaired_surrogate(header)
        .then(|| "an escape is half of a surrogate pair on its own".to_string())
}

/// Whether a `\u` escape names a surrogate that has no partner. JSON has
/// backslashes only in strings, so they can be followed without the strings.
fn has_unpaired_surrogate(mut rest: &[u8]) -> bool {
    /// The code unit of the `\u` escape that `bytes` start with.
    fn unit(bytes: &[u8]) -> Option<u32> {
        let digits = bytes.strip_prefix(b"\\u")?.get(..4)?;
        digits.iter().try_fold(0, |unit, &digit| {
            Some(unit << 4 | char::from(digit).to_digit(16)?)
        })
    }
    while let Some(at) = rest.iter().position(|&byte| byte == b'\\') {
        rest = &rest[at..];
        let length = match unit(rest) {
            Some(0xd800..=0xdbff)
                if matches!(rest.get(6..).and_then(unit), Some(0xdc00..=0xdfff)) =>
            {
                12
            }
            Some(0xd800..=0xdfff) => return true,
            Some(_) => 6,
            // Any other escape, or a broken one, which the parser refuses.
            None => 2,
        };
        rest = rest.get(length..).unwrap_or_default();
    }
    false
}

/// The longest start of `text` that is short enough to quote.
fn quoted(text: &str) -> &str {
    &text[..text.floor_char_boundary(QUOTED_BYTES)]
}

/// Where the tensor data is in the file.
#[derive(Clone, Copy)]
struct Data {
    start: u64,
    length: u64,
}

/// The bytes of the data that one tensor is said to have.
struct Range {
    begin: u64,
    end: u64,
    name: String,
}

/// What the header has been found to hold so far.
struct Collector<'a> {
    builder: &'a mut ReportBuilder,
    data: Option<Data>,
    names: Names,
    tensors: u64,
    metadata: u64,
    ranges: Vec<Range>,
    /// Whether `ranges` has every tensor, so that gaps can be told.
    every_range: bool,
}

impl Collector<'_> {
    fn warn(&mut self, id: &'static str, message: &str, offset: Option<u64>) {
        warn(self.builder, id, message, offset);
    }

    /// A limit was reached, so part of the header is not analyzed.
    fn limit(&mut self, reason: &str) {
        self.warn("safetensors-header-limit", reason, None);
        self.builder.incomplete(reason);
    }

    fn duplicate(&mut self, what: &str, name: &str) {
        let message = format!("the {what} \"{}\" is used twice", quoted(name));
        self.warn("safetensors-duplicate-key", &message, None);
    }

    fn array_description(&mut self, tensor: &str) {
        let message = format!(
            "tensor \"{}\" is described by an array, where the format has an object",
            quoted(tensor)
        );
        self.builder.finding(
            "safetensors-array-description",
            Severity::Info,
            &message,
            None,
        );
    }

    fn extra_field(&mut self, tensor: &str, field: &str) {
        let message = format!(
            "tensor \"{}\" has the field \"{}\", which the format does not have",
            quoted(tensor),
            quoted(field)
        );
        self.builder
            .finding("safetensors-extra-field", Severity::Info, &message, None);
    }

    fn tensor(&mut self, name: &str, description: &Description) {
        let Description {
            dtype,
            shape,
            offsets: (begin, end),
        } = description;
        let (begin, end) = (*begin, *end);
        let at = self.data.and_then(|data| data.start.checked_add(begin));
        let bits = bits_per_element(dtype);
        let parameters = shape.as_deref().and_then(|shape| scaled_count(shape, 1));
        let bytes = end.checked_sub(begin);
        if bits.is_none() {
            let message = format!(
                "tensor \"{}\" has the dtype \"{}\", which is not known",
                quoted(name),
                quoted(dtype)
            );
            self.warn("safetensors-unknown-dtype", &message, at);
            self.builder
                .incomplete("a tensor has a dtype this version does not know");
        }
        // The size the dtype and the shape make, in whole bytes. Without both
        // there is nothing to compare the range with.
        let mismatch = match (bits, shape) {
            (Some(bits), Some(shape)) => {
                let size = scaled_count(shape, bits)
                    .filter(|total| total.is_multiple_of(8))
                    .map(|total| total / 8);
                size.is_none() || size != bytes
            }
            _ => bytes.is_none(),
        };
        if mismatch {
            let message = format!(
                "tensor \"{}\" has the range [{begin}, {end}], which its dtype and shape do not fill",
                quoted(name)
            );
            self.warn("safetensors-size-mismatch", &message, at);
        }
        if self.data.is_some_and(|data| begin.max(end) > data.length) {
            let message = format!(
                "the data of tensor \"{}\" ends past the end of the file",
                quoted(name)
            );
            self.warn("safetensors-out-of-bounds", &message, at);
            self.builder
                .incomplete("the file ends before the tensor data it describes");
        }
        self.builder.tensor(&Tensor {
            name,
            dtype,
            known_dtype: bits.is_some(),
            shape: shape.as_deref().unwrap_or_default(),
            parameters,
            bytes,
            offset: Some(begin),
            truncated: false,
        });
        if bytes.is_some() {
            self.ranges.push(Range {
                begin,
                end,
                name: quoted(name).to_string(),
            });
        }
    }
}

/// The ranges have to follow each other from the start of the data to the end
/// of the file.
fn layout(builder: &mut ReportBuilder, data: Data, mut ranges: Vec<Range>) {
    // Stable, so ties stay in the order of the header.
    ranges.sort_by_key(|range| (range.begin, range.end));
    let at = |offset: u64| data.start.checked_add(offset);
    let mut reached = 0;
    for range in &ranges {
        if range.begin > reached {
            let message = format!(
                "{} bytes before tensor \"{}\" belong to no tensor",
                range.begin - reached,
                range.name
            );
            warn(builder, "safetensors-hole", &message, at(reached));
        } else if range.begin < reached {
            let message = format!(
                "tensor \"{}\" starts inside the data of another tensor",
                range.name
            );
            warn(builder, "safetensors-overlap", &message, at(range.begin));
        }
        reached = reached.max(range.end);
    }
    if reached < data.length {
        let message = format!("{} bytes follow the last tensor", data.length - reached);
        warn(builder, "safetensors-trailing-bytes", &message, at(reached));
    }
}

/// The dtypes of the reference reader and the bits of one element.
fn bits_per_element(dtype: &str) -> Option<u64> {
    Some(match dtype {
        "F4" => 4,
        "F6_E2M3" | "F6_E3M2" => 6,
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" | "F8_E8M0" | "F8_E4M3FNUZ"
        | "F8_E5M2FNUZ" => 8,
        "I16" | "U16" | "F16" | "BF16" => 16,
        "I32" | "U32" | "F32" => 32,
        "C64" | "F64" | "I64" | "U64" => 64,
        _ => return None,
    })
}

/// `factor` times the number of elements. As in the reference reader, the
/// factor and the dimensions that are not zero have to have a product that
/// fits, even when another dimension is zero.
fn scaled_count(shape: &[u64], factor: u64) -> Option<u64> {
    let others = shape
        .iter()
        .filter(|&&dim| dim != 0)
        .try_fold(factor, |count, &dim| count.checked_mul(dim))?;
    Some(if shape.contains(&0) { 0 } else { others })
}

fn parse(header: &[u8], collector: &mut Collector<'_>) -> serde_json::Result<()> {
    let mut deserializer = serde_json::Deserializer::from_slice(header);
    Header(collector).deserialize(&mut deserializer)?;
    // Only whitespace may follow the object.
    deserializer.end()
}

/// The top-level object.
struct Header<'a, 'b>(&'a mut Collector<'b>);

impl<'de> DeserializeSeed<'de> for Header<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Header<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object of tensor descriptions")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let collector = self.0;
        while let Some(name) = map.next_key::<String>()? {
            if name != METADATA_KEY && collector.tensors >= TENSORS {
                collector.limit("tensors past the first 1,000,000 are not read");
                collector.every_range = false;
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            if !collector.names.insert(name.as_bytes()) {
                collector.duplicate("name", &name);
            }
            if name == METADATA_KEY {
                map.next_value_seed(MetadataMap(&mut *collector))?;
            } else {
                let description = map.next_value_seed(TensorObject {
                    collector: &mut *collector,
                    name: &name,
                })?;
                collector.tensors += 1;
                collector.tensor(&name, &description);
            }
        }
        Ok(())
    }
}

/// The value of `__metadata__`: `null` or an object of strings.
struct MetadataMap<'a, 'b>(&'a mut Collector<'b>);

impl<'de> DeserializeSeed<'de> for MetadataMap<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for MetadataMap<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("null or an object of strings")
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let collector = self.0;
        let mut keys = Names::default();
        while let Some(key) = map.next_key::<String>()? {
            if collector.metadata >= METADATA_ENTRIES {
                collector.limit("metadata entries past the first 1,000,000 are not read");
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            let value = map.next_value::<String>()?;
            if !keys.insert(key.as_bytes()) {
                collector.duplicate("metadata key", &key);
            }
            collector.metadata += 1;
            collector.builder.metadata(&Metadata {
                key: &key,
                kind: "string",
                value: &value,
                count: None,
                truncated: false,
            });
        }
        Ok(())
    }
}

/// What the header says of one tensor.
struct Description {
    dtype: String,
    /// `None` when it has more dimensions than are kept.
    shape: Option<Vec<u64>>,
    offsets: (u64, u64),
}

/// The object that describes the tensor `name`.
struct TensorObject<'a, 'b> {
    collector: &'a mut Collector<'b>,
    name: &'a str,
}

impl<'de> DeserializeSeed<'de> for TensorObject<'_, '_> {
    type Value = Description;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Description, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for TensorObject<'_, '_> {
    type Value = Description;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object with `dtype`, `shape` and `data_offsets`")
    }

    /// `[dtype, shape, data_offsets]`, which the reference reader's derived
    /// deserializer takes too.
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Description, A::Error> {
        let dtype = sequence.next_element::<String>()?;
        let shape = sequence.next_element::<Shape>()?;
        let offsets = sequence.next_element::<(u64, u64)>()?;
        let (Some(dtype), Some(shape), Some(offsets), None) = (
            dtype,
            shape,
            offsets,
            sequence.next_element::<IgnoredAny>()?,
        ) else {
            return Err(de::Error::custom(
                "a tensor description that is an array has three elements",
            ));
        };
        self.collector.array_description(self.name);
        Ok(self.described(dtype, shape, offsets))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Description, A::Error> {
        let mut dtype = None;
        let mut shape = None;
        let mut offsets = None;
        while let Some(field) = map.next_key::<String>()? {
            // The first of two is kept.
            let repeated = match field.as_str() {
                "dtype" => {
                    let value = map.next_value::<String>()?;
                    let repeated = dtype.is_some();
                    dtype.get_or_insert(value);
                    repeated
                }
                "shape" => {
                    let value = map.next_value::<Shape>()?;
                    let repeated = shape.is_some();
                    shape.get_or_insert(value);
                    repeated
                }
                "data_offsets" => {
                    let value = map.next_value::<(u64, u64)>()?;
                    let repeated = offsets.is_some();
                    offsets.get_or_insert(value);
                    repeated
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    self.collector.extra_field(self.name, &field);
                    false
                }
            };
            if repeated {
                self.collector.duplicate("field", &field);
            }
        }
        let dtype = dtype.ok_or_else(|| de::Error::missing_field("dtype"))?;
        let shape = shape.ok_or_else(|| de::Error::missing_field("shape"))?;
        let offsets = offsets.ok_or_else(|| de::Error::missing_field("data_offsets"))?;
        Ok(self.described(dtype, shape, offsets))
    }
}

impl TensorObject<'_, '_> {
    fn described(self, dtype: String, Shape(shape): Shape, offsets: (u64, u64)) -> Description {
        if shape.is_none() {
            self.collector
                .limit("a tensor has more than 32 dimensions, which are not kept");
        }
        Description {
            dtype,
            shape,
            offsets,
        }
    }
}

/// An array of dimensions, or `None` past the rank limit.
struct Shape(Option<Vec<u64>>);

impl<'de> Deserialize<'de> for Shape {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(Dimensions)
    }
}

struct Dimensions;

impl<'de> Visitor<'de> for Dimensions {
    type Value = Shape;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of dimensions")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Shape, A::Error> {
        let mut dims = Vec::new();
        while let Some(dim) = sequence.next_element::<u64>()? {
            if dims.len() == TENSOR_RANK as usize {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(Shape(None));
            }
            dims.push(dim);
        }
        Ok(Shape(Some(dims)))
    }
}
