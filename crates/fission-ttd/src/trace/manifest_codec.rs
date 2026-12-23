//! Byte encoding of [`LaunchManifest`], the first section of a `.fisstrace`.

use super::codec::{Dec, DecodeError, Enc};
use super::launch_manifest::{DynlinkManifest, HostFileIdentity, LaunchManifest, LibraryIdentity};

fn put_file(e: &mut Enc, f: &HostFileIdentity) {
    // A path that is not UTF-8 is stored lossily; it is an identity for
    // humans and diffing, the hash is what proves the bytes.
    e.str(&f.path.to_string_lossy());
    e.str(&f.blake3);
}

fn get_file(d: &mut Dec<'_>) -> Result<HostFileIdentity, DecodeError> {
    Ok(HostFileIdentity {
        path: d.str()?.into(),
        blake3: d.str()?,
    })
}

impl LaunchManifest {
    /// Encode for storage in a trace section.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::default();
        e.str(&self.binary_hash);
        e.str(&self.arch);
        match &self.dynlink {
            None => e.bool(false),
            Some(dl) => {
                e.bool(true);
                e.str(&dl.mode);
                e.bool(dl.host_interpreter_requested);
                e.bool(dl.lazy_bind);
                match &dl.interpreter {
                    None => e.bool(false),
                    Some(f) => {
                        e.bool(true);
                        put_file(&mut e, f);
                    }
                }
                e.u64(dl.libraries.len() as u64);
                for lib in &dl.libraries {
                    e.str(&lib.soname);
                    put_file(&mut e, &lib.file);
                    e.u64(lib.base);
                }
            }
        }
        e.0
    }

    /// Decode what [`encode`](Self::encode) wrote; any malformed input is an
    /// error.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let binary_hash = d.str()?;
        let arch = d.str()?;
        let dynlink = if d.bool("dynlink presence")? {
            let mode = d.str()?;
            let host_interpreter_requested = d.bool("host interpreter requested")?;
            let lazy_bind = d.bool("lazy bind")?;
            let interpreter = if d.bool("interpreter presence")? {
                Some(get_file(&mut d)?)
            } else {
                None
            };
            let n = d.count()?;
            let mut libraries = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                libraries.push(LibraryIdentity {
                    soname: d.str()?,
                    file: get_file(&mut d)?,
                    base: d.u64()?,
                });
            }
            Some(DynlinkManifest {
                mode,
                host_interpreter_requested,
                lazy_bind,
                interpreter,
                libraries,
            })
        } else {
            None
        };
        d.finish()?;
        Ok(Self {
            binary_hash,
            arch,
            dynlink,
        })
    }
}
