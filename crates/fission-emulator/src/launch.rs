//! The identity of what an emulator was launched from.
//!
//! See [`fission_ttd::trace::LaunchManifest`] for why. The values are the ones
//! the launch recorded when it read the host (file hashes, the options it
//! decided with), not a second look at the host now.

use fission_ttd::trace::{DynlinkManifest, HostFileIdentity, LaunchManifest, LibraryIdentity};

use crate::core::Emulator;
use crate::os::linux::dynlink::{DynlinkInfo, DynlinkMode};

fn mode_name(mode: &DynlinkMode) -> &'static str {
    match mode {
        DynlinkMode::Static => "static",
        DynlinkMode::HleGot => "hle_got",
        DynlinkMode::SharedLibs => "shared_libs",
        DynlinkMode::Interpreter => "interpreter",
    }
}

/// The dynamic-linking half of a launch manifest, from what the launch
/// recorded.
pub fn dynlink_manifest(info: &DynlinkInfo) -> DynlinkManifest {
    // The interpreter was mapped only when both its path and its hash were
    // recorded; a path alone would be an identity the launch never checked.
    let interpreter = match (&info.host_interp_path, &info.host_interp_blake3) {
        (Some(path), Some(blake3)) => Some(HostFileIdentity {
            path: path.into(),
            blake3: blake3.clone(),
        }),
        _ => None,
    };
    DynlinkManifest {
        mode: mode_name(&info.mode).to_string(),
        host_interpreter_requested: info.host_interpreter_requested,
        lazy_bind: info.lazy_bind,
        interpreter,
        libraries: info
            .loaded_lib_identities
            .iter()
            .map(|lib| LibraryIdentity {
                soname: lib.soname.clone(),
                file: HostFileIdentity {
                    path: lib.canonical_path.clone(),
                    blake3: lib.blake3.clone(),
                },
                base: lib.base,
            })
            .collect(),
    }
}

impl Emulator {
    /// What this emulator was launched from: the binary, the architecture and,
    /// for a Linux guest, how it was dynamically linked and from which host
    /// files. A recording reopened in another process compares the manifest of
    /// its relaunch with the recorded one before replaying anything.
    pub fn launch_manifest(&self) -> LaunchManifest {
        LaunchManifest {
            binary_hash: self.binary.hash.clone(),
            arch: self.arch.name.to_string(),
            dynlink: self
                .image_info
                .as_ref()
                .map(|image| dynlink_manifest(&image.dynlink)),
        }
    }
}
