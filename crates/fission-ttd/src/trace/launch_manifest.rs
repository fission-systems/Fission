//! What a guest was launched from, so a recording can tell whether the launch
//! it is being replayed against is the same one.
//!
//! Inside one process this changes nothing: the libraries a launch loads are
//! in guest memory already, and a seek restores memory. It matters when a
//! recording is reopened in another process, which launches the guest again
//! and reads the host again: a different `ld.so`, another copy of a shared
//! library, or a different option would give the replay a different machine
//! while every checkpoint still looked well-formed.
//!
//! The manifest holds identities, not bytes: paths and content hashes the
//! caller computed *when the launch read them*. Comparing two manifests is
//! pure; building one is the emulator's job.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// A host file the launch read, and the hash of what it read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFileIdentity {
    pub path: PathBuf,
    pub blake3: String,
}

/// One shared library the launch mapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryIdentity {
    pub soname: String,
    pub file: HostFileIdentity,
    /// Where in the guest it was mapped.
    pub base: u64,
}

/// The dynamic-linking side of a launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynlinkManifest {
    /// `static`, `hle_got`, `shared_libs` or `interpreter`.
    pub mode: String,
    /// Whether mapping the guest's own interpreter was asked for. Asked and
    /// done differ when the host has no such file; both are kept.
    pub host_interpreter_requested: bool,
    /// Whether PLT slots bind on first call instead of at load.
    pub lazy_bind: bool,
    /// The interpreter file that was mapped, if one was.
    pub interpreter: Option<HostFileIdentity>,
    /// The shared libraries mapped, in load order.
    pub libraries: Vec<LibraryIdentity>,
}

/// Everything about a launch that a replay in another process must match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchManifest {
    /// Hash of the main binary.
    pub binary_hash: String,
    /// The architecture the guest runs as.
    pub arch: String,
    /// `None` when the launch did no dynamic linking (a PE guest, for one).
    pub dynlink: Option<DynlinkManifest>,
}

/// One way a launch differs from the recorded one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchMismatch {
    BinaryHash {
        recorded: String,
        current: String,
    },
    Arch {
        recorded: String,
        current: String,
    },
    /// One side did dynamic linking and the other did not.
    DynlinkPresence {
        recorded: bool,
        current: bool,
    },
    DynlinkMode {
        recorded: String,
        current: String,
    },
    HostInterpreterRequested {
        recorded: bool,
        current: bool,
    },
    LazyBind {
        recorded: bool,
        current: bool,
    },
    Interpreter {
        recorded: Option<HostFileIdentity>,
        current: Option<HostFileIdentity>,
    },
    /// A library the recording loaded is not loaded now.
    LibraryMissing {
        soname: String,
    },
    /// A library is loaded now that the recording did not load.
    LibraryUnexpected {
        soname: String,
    },
    /// The same soname resolved to a different file or content.
    LibraryFile {
        soname: String,
        recorded: HostFileIdentity,
        current: HostFileIdentity,
    },
    LibraryBase {
        soname: String,
        recorded: u64,
        current: u64,
    },
}

impl LaunchManifest {
    /// What differs between this (recorded) launch and `current`, in a
    /// deterministic order. Empty means the launches match on everything the
    /// manifest holds, which is not a claim about anything it does not.
    pub fn diff(&self, current: &LaunchManifest) -> Vec<LaunchMismatch> {
        let mut out = Vec::new();
        if self.binary_hash != current.binary_hash {
            out.push(LaunchMismatch::BinaryHash {
                recorded: self.binary_hash.clone(),
                current: current.binary_hash.clone(),
            });
        }
        if self.arch != current.arch {
            out.push(LaunchMismatch::Arch {
                recorded: self.arch.clone(),
                current: current.arch.clone(),
            });
        }
        match (&self.dynlink, &current.dynlink) {
            (None, None) => {}
            (Some(recorded), Some(current)) => recorded.diff_into(current, &mut out),
            (recorded, current) => out.push(LaunchMismatch::DynlinkPresence {
                recorded: recorded.is_some(),
                current: current.is_some(),
            }),
        }
        out
    }
}

impl DynlinkManifest {
    fn diff_into(&self, current: &DynlinkManifest, out: &mut Vec<LaunchMismatch>) {
        if self.mode != current.mode {
            out.push(LaunchMismatch::DynlinkMode {
                recorded: self.mode.clone(),
                current: current.mode.clone(),
            });
        }
        if self.host_interpreter_requested != current.host_interpreter_requested {
            out.push(LaunchMismatch::HostInterpreterRequested {
                recorded: self.host_interpreter_requested,
                current: current.host_interpreter_requested,
            });
        }
        if self.lazy_bind != current.lazy_bind {
            out.push(LaunchMismatch::LazyBind {
                recorded: self.lazy_bind,
                current: current.lazy_bind,
            });
        }
        if self.interpreter != current.interpreter {
            out.push(LaunchMismatch::Interpreter {
                recorded: self.interpreter.clone(),
                current: current.interpreter.clone(),
            });
        }
        let recorded: BTreeMap<&str, &LibraryIdentity> = self
            .libraries
            .iter()
            .map(|lib| (lib.soname.as_str(), lib))
            .collect();
        let now: BTreeMap<&str, &LibraryIdentity> = current
            .libraries
            .iter()
            .map(|lib| (lib.soname.as_str(), lib))
            .collect();
        for (soname, was) in &recorded {
            match now.get(soname) {
                None => out.push(LaunchMismatch::LibraryMissing {
                    soname: soname.to_string(),
                }),
                Some(is) => {
                    if was.file != is.file {
                        out.push(LaunchMismatch::LibraryFile {
                            soname: soname.to_string(),
                            recorded: was.file.clone(),
                            current: is.file.clone(),
                        });
                    }
                    if was.base != is.base {
                        out.push(LaunchMismatch::LibraryBase {
                            soname: soname.to_string(),
                            recorded: was.base,
                            current: is.base,
                        });
                    }
                }
            }
        }
        for soname in now.keys().filter(|s| !recorded.contains_key(*s)) {
            out.push(LaunchMismatch::LibraryUnexpected {
                soname: soname.to_string(),
            });
        }
    }
}
