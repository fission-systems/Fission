//! One rule for which bytes a command analyses when its input is packed.
//!
//! Every command that reads code statically -- the one-shot commands, `db`,
//! `call`, `verify`, `evidence`, `script` and a debug session's script
//! view -- analyses the image Fission rebuilds from a packed file, so
//! an address one of them prints is an address the others accept, and the
//! analysis database is keyed by the same image hash everywhere. `--no-unpack`
//! turns this off for all of them at once.
//!
//! Commands that *execute* the file (`sandbox`, `debug`) run it as it is on
//! disk: the stub restores the original layout in memory before reaching the
//! program, so the addresses they report are the same ones.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use fission_loader::loader::packers::{UnpackProvenance, unpack_static};
use fission_loader::loader::{LoadedBinary, model_format_of_file, model_refusal};

static NO_UNPACK: AtomicBool = AtomicBool::new(false);

/// Record the global `--no-unpack` flag for every command in this process.
pub(crate) fn set_no_unpack(value: bool) {
    NO_UNPACK.store(value, Ordering::Relaxed);
}

pub(crate) fn no_unpack() -> bool {
    NO_UNPACK.load(Ordering::Relaxed)
}

/// Swap packed bytes for the statically unpacked image, saying so on stderr.
/// Returns the input unchanged when there is nothing to unpack, when
/// `--no-unpack` is set, or when unpacking fails (with a warning).
pub(crate) fn unpack_for_analysis(
    bytes: Vec<u8>,
    label: &Path,
) -> (Vec<u8>, Option<UnpackProvenance>) {
    if no_unpack() {
        return (bytes, None);
    }
    match unpack_static(&bytes) {
        Ok(Some(derived)) => {
            let origin = &derived.provenance;
            eprintln!(
                "[*] `{}` is packed with {} ({}); analysing the original image rebuilt \
                 from it statically ({} -> {} bytes). The file is unchanged; \
                 --no-unpack analyses the packed bytes instead.",
                label.display(),
                origin.packer,
                origin.method,
                origin.packed_size,
                origin.derived_size
            );
            for note in &origin.limitations {
                eprintln!("[*] unpack: {note}");
            }
            (derived.bytes, Some(derived.provenance))
        }
        Ok(None) => (bytes, None),
        Err(err) => {
            eprintln!(
                "[!] `{}` has a UPX header but could not be unpacked statically ({err}); \
                 analysing the packed bytes.",
                label.display()
            );
            (bytes, None)
        }
    }
}

/// Fail before a binary is loaded when the SLEIGH specs or the Ghidra data
/// are missing. Without them the loader cannot pick a language or every lift
/// fails; discovery then keeps only entry points and exports, and the command
/// would print that as if it were the whole program. Every path that loads a
/// binary for analysis calls this first.
pub(crate) fn require_runtime_resources() -> Result<()> {
    fission_core::resource_roots::require_runtime_resources().map_err(anyhow::Error::new)
}

/// Refuse a model file given where a program is expected. Only its start is
/// read, so this comes before the file is read whole and before any resource
/// is looked for: every path that loads a program calls it first.
///
/// A file that cannot be looked at is not refused here. The read that follows
/// reports it, with the code that read gives.
pub(crate) fn refuse_model_file(path: &Path) -> Result<()> {
    match model_format_of_file(path) {
        Ok(Some(format)) => Err(anyhow::Error::new(model_refusal(format))
            .context(format!("cannot load `{}` as a program", path.display()))),
        Ok(None) | Err(_) => Ok(()),
    }
}

/// Load `path` the way every static command does: unpacked when possible.
pub(crate) fn load_analysed(path: &Path) -> Result<LoadedBinary> {
    refuse_model_file(path)?;
    require_runtime_resources()?;
    let bytes = std::fs::read(path)
        .map_err(crate::cli::contract::mark_input_read_error)
        .with_context(|| format!("failed to read binary at {}", path.display()))?;
    let (bytes, unpacked_from) = unpack_for_analysis(bytes, path);
    let mut binary = LoadedBinary::from_bytes(bytes, path.to_string_lossy().to_string())
        .with_context(|| format!("failed to parse binary at {}", path.display()))?;
    binary.unpacked_from = unpacked_from.map(std::sync::Arc::new);
    Ok(binary)
}
