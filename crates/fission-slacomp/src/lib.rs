//! Fission's SLEIGH compiler: a `.slaspec` and its includes to a `.sla` image.
//!
//! On the runtime path since ADR 0022: the repository has no compiled `.sla`,
//! and `fission-sleigh` compiles each language from the embedded spec source
//! on first use, checking the element stream against the pinned
//! `compiled.sha256` before caching the image. It also builds a frontend
//! directly from [`compile_slaspec_stream`]. The parity test checks every spec
//! against those digests, which were recorded from the `.sla` files Ghidra's
//! Java `support/sleigh` built and this compiler reproduced byte for byte.
//!
//! The compiler is a port of Ghidra's `slgh_compile`/`slghparse`/`slghscan`
//! (C++), adapted from the Apache-2.0 `kuna-slacomp` crate and the parts of
//! `kuna-sleigh`, `kuna-base` and `kuna-num` it compiles against. Those were
//! folded into this crate as private modules (`base`, `num`, `sleigh`,
//! `compiler`) and cut down to what the compiler reaches; `README.md` maps
//! each file to its kuna source. Two things differ
//! from the C++ compiler on purpose, both so the output matches the Java
//! compiler that built the checked-in files: decision fields are ranked with
//! fdlibm's `log` ([`sleigh::fdlibm_log`]), and the image is compressed by a
//! deflate that reproduces zlib's level-6 output ([`base::deflate`]).

#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;

mod base;
mod compiler;
mod num;
mod sleigh;

pub use compiler::slacompmain::main as slacomp_main;
pub use compiler::SleighCompile;

/// A spec that did not compile. The message ends with the compiler's own
/// diagnostics; the library never prints them (only the `fission_slacomp`
/// command line does, as `sleigh` does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError(pub String);

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CompileError {}

/// Reads one spec or `@include` file by path (see
/// [`compile_slaspec_with_reader`]).
pub type SourceReader = fn(&Path) -> std::io::Result<Vec<u8>>;

/// Compile `slaspec` with default options and return the `.sla` image.
///
/// The spec is compiled as `sleigh <name>.slaspec` run from its own directory
/// compiles it, which is how the checked-in files were built: the source file
/// names recorded in the image are relative to that directory. The process's
/// working directory is not consulted or changed.
pub fn compile_slaspec(slaspec: &Path) -> Result<Vec<u8>, CompileError> {
    compile_slaspec_with_diagnostics(slaspec).map(|(image, _)| image)
}

/// [`compile_slaspec`], also returning the compiler's warnings (the lines
/// `sleigh` prints to stderr, such as `WARN  390 NOP constructors found`),
/// for the caller to log as it sees fit. Nothing is printed.
pub fn compile_slaspec_with_diagnostics(
    slaspec: &Path,
) -> Result<(Vec<u8>, Vec<String>), CompileError> {
    compile_with(slaspec, None, |compiler, name| {
        compiler.compile_to_bytes(name)
    })
}

/// [`compile_slaspec_with_diagnostics`], reading the spec and its includes
/// through `read` instead of the host file system: for a host whose spec
/// tree is served from memory (`fission-sleigh` passes its resource reader,
/// which a WebAssembly build mounts the embedded specs into). The image does
/// not depend on how the files were read.
pub fn compile_slaspec_with_reader(
    slaspec: &Path,
    read: SourceReader,
) -> Result<(Vec<u8>, Vec<String>), CompileError> {
    compile_with(slaspec, Some(read), |compiler, name| {
        compiler.compile_to_bytes(name)
    })
}

/// Compile `slaspec` as [`compile_slaspec`] does and return the packed element
/// stream, uncompressed: the bytes a `.sla` image holds after its `sla\x04`
/// header once inflated. This is what the digest manifest
/// (`crates/fission-sleigh/specs/compiled.sha256`) pins, independent of compression.
pub fn compile_slaspec_stream(slaspec: &Path) -> Result<Vec<u8>, CompileError> {
    compile_slaspec_stream_with_reader(slaspec, None)
}

/// [`compile_slaspec_stream`], reading through `read` when given (see
/// [`compile_slaspec_with_reader`]).
pub fn compile_slaspec_stream_with_reader(
    slaspec: &Path,
    read: Option<SourceReader>,
) -> Result<Vec<u8>, CompileError> {
    compile_with(slaspec, read, |compiler, name| {
        compiler.compile_to_stream(name)
    })
    .map(|(s, _)| s)
}

fn compile_with(
    slaspec: &Path,
    read: Option<SourceReader>,
    compile: impl FnOnce(&mut SleighCompile, &str) -> base::error::SlaResult<Option<Vec<u8>>>,
) -> Result<(Vec<u8>, Vec<String>), CompileError> {
    let name = slaspec
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CompileError(format!("not a file name: {}", slaspec.display())))?;
    let dir = slaspec.parent().unwrap_or_else(|| Path::new("."));
    let mut compiler = SleighCompile::new();
    compiler.set_base_dir(dir);
    if let Some(read) = read {
        compiler.set_source_reader(read);
    }
    compiler.collect_diagnostics();
    let result = compile(&mut compiler, name);
    let diagnostics = compiler.take_diagnostics();
    let with_diagnostics = |what: String| {
        CompileError(if diagnostics.is_empty() {
            what
        } else {
            format!("{what}:\n{}", diagnostics.join("\n"))
        })
    };
    match result {
        Ok(Some(bytes)) => Ok((bytes, diagnostics)),
        Ok(None) => Err(with_diagnostics(format!(
            "{} did not compile",
            slaspec.display()
        ))),
        Err(e) => Err(with_diagnostics(format!(
            "{}: {}",
            slaspec.display(),
            e.explain()
        ))),
    }
}
