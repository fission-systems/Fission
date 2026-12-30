//! Bounded, non-executing analysis of AI model files.
//!
//! This crate owns the model formats: which format a file claims to be, reading
//! it by range within fixed limits, and the report of what is in it
//! ([`analyze`]). Nothing from a file is executed, rendered or opened as a path,
//! and every string from a file is escaped before it is printed
//! ([`sanitize`]).

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::io;
use std::path::Path;

use crate::detect::reads_as_a_pickle;
use crate::limits::{POLYGLOT_OPCODES, UNCLAIMED_FIELDS};
use crate::pickle::walk::{WalkEnd, walk};
use crate::report::ReportBuilder;
use crate::wrapper::Wrapper;

mod detect;
/// Synthetic files for the unit tests of the analyzers.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod fixtures;
mod gguf;
pub mod limits;
mod names;
mod onnx;
mod pickle;
mod report;
mod safetensors;
pub mod sanitize;
mod source;
mod wrapper;

pub use detect::{ModelFormat, sniff, sniff_source};
pub use report::{
    ContainerInfo, Coverage, CoverageState, DtypeCount, Finding, Listing, Location, MetadataEntry,
    Options, Report, Severity, Summary, TensorEntry, Verdict,
};
pub use source::{FileSource, Source};

/// Why there is no report.
#[derive(Debug)]
pub enum AnalyzeError {
    /// The input is no model format, nor one that a model file comes in.
    NotAModel,
    /// The input could not be read.
    Io(io::Error),
}

impl fmt::Display for AnalyzeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAModel => formatter.write_str("the input is not a model file"),
            Self::Io(error) => write!(formatter, "the input could not be read: {error}"),
        }
    }
}

impl Error for AnalyzeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotAModel => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for AnalyzeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What a file is taken to be.
#[derive(Clone, Copy)]
enum Reading {
    Model(ModelFormat),
    Wrapper(Wrapper),
}

impl fmt::Display for Reading {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Model(format) => format.fmt(formatter),
            Self::Wrapper(wrapper) => wrapper.fmt(formatter),
        }
    }
}

/// Analyze a file. GGUF and safetensors are analyzed; the other formats are
/// named, with incomplete coverage.
///
/// A file that claims a format gets a report however broken it is. Then every
/// other way of reading it is looked for, and a second one makes coverage
/// incomplete.
///
/// # Errors
///
/// [`AnalyzeError::NotAModel`] for anything else, and [`AnalyzeError::Io`] when
/// `source` cannot be read.
pub fn analyze(source: &mut dyn Source, options: &Options) -> Result<Report, AnalyzeError> {
    let reading = identify(source)?.ok_or(AnalyzeError::NotAModel)?;
    let mut builder = ReportBuilder::new(&reading.to_string(), source.len(), options);
    match reading {
        Reading::Model(ModelFormat::Gguf) => gguf::analyze(source, &mut builder)?,
        Reading::Model(ModelFormat::Safetensors) => safetensors::analyze(source, &mut builder)?,
        _ => builder.incomplete(&format!("{reading} analysis is not implemented yet")),
    }
    // A legacy `torch.save` file is itself a stream of pickles.
    if matches!(
        reading,
        Reading::Model(ModelFormat::Pickle | ModelFormat::TorchLegacy)
    ) {
        look_for_a_crossed_frame(source, &mut builder)?;
    } else {
        look_for_a_pickle(source, &mut builder)?;
    }
    if !matches!(reading, Reading::Wrapper(Wrapper::Zip)) {
        look_for_a_zip(source, &mut builder)?;
    }
    Ok(builder.finish())
}

/// [`analyze`] the regular file at `path`.
///
/// # Errors
///
/// As [`analyze`]. A path that is not a regular file is an
/// [`io::ErrorKind::InvalidInput`] error and is not opened.
pub fn analyze_file(path: &Path, options: &Options) -> Result<Report, AnalyzeError> {
    analyze(&mut FileSource::open(path)?, options)
}

/// The format the input claims, else the wrapper it starts as, else a pickle or
/// an ONNX model that no signature claims, else a ZIP told by its end.
fn identify(source: &mut dyn Source) -> io::Result<Option<Reading>> {
    if let Some(format) = sniff_source(source)? {
        return Ok(Some(Reading::Model(format)));
    }
    if let Some(wrapper) = wrapper::magic(source)? {
        return Ok(Some(Reading::Wrapper(wrapper)));
    }
    if reads_as_a_pickle(&walk(source, POLYGLOT_OPCODES)?) {
        return Ok(Some(Reading::Model(ModelFormat::Pickle)));
    }
    if onnx::matches(source, UNCLAIMED_FIELDS)? {
        return Ok(Some(Reading::Model(ModelFormat::Onnx)));
    }
    let zip = wrapper::zip_end_record(source)?;
    Ok(zip.map(|_| Reading::Wrapper(Wrapper::Zip)))
}

fn look_for_a_pickle(source: &mut dyn Source, builder: &mut ReportBuilder) -> io::Result<()> {
    let walk = walk(source, POLYGLOT_OPCODES)?;
    let second = walk
        .first_import_or_call
        .map(|offset| {
            (
                offset,
                "the file is also a pickle from its first byte, and loading it as one imports or calls something",
            )
        })
        .or_else(|| {
            let message = "the file is also a pickle from its first byte, and readers disagree on what it runs: a read crosses the end of a frame";
            walk.crossed_frame.map(|offset| (offset, message))
        });
    if let Some((offset, message)) = second {
        second_reading(builder, "polyglot-pickle", message, offset);
        builder.incomplete("the pickle reading of the file is not analyzed");
    } else if walk.end == WalkEnd::Budget {
        builder.incomplete(
            "the pickle reading of the file is longer than the 5,000,000 opcodes that are walked",
        );
    }
    Ok(())
}

fn look_for_a_crossed_frame(
    source: &mut dyn Source,
    builder: &mut ReportBuilder,
) -> io::Result<()> {
    if let Some(offset) = walk(source, POLYGLOT_OPCODES)?.crossed_frame {
        let location = Location {
            member: None,
            offset: Some(offset),
        };
        builder.finding(
            "pickle-frame-straddle",
            Severity::Warning,
            "a read crosses the end of a frame, which no pickler writes; readers of the file disagree on what follows",
            Some(location),
        );
    }
    Ok(())
}

fn look_for_a_zip(source: &mut dyn Source, builder: &mut ReportBuilder) -> io::Result<()> {
    if let Some(offset) = wrapper::zip_end_record(source)? {
        second_reading(
            builder,
            "polyglot-zip",
            "the file is also a ZIP archive: it has an end of central directory record",
            offset,
        );
        builder.incomplete("the ZIP reading of the file is not analyzed");
    }
    Ok(())
}

fn second_reading(builder: &mut ReportBuilder, id: &'static str, message: &str, offset: u64) {
    let location = Location {
        member: None,
        offset: Some(offset),
    };
    builder.finding(id, Severity::Warning, message, Some(location));
}
