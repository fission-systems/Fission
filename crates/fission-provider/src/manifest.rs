//! The provider manifest (RFC 0001 section 6.1).

use std::io::Read;
use std::path::{Path, PathBuf};

use fission_plugin_protocol::{VERSION_V1, codes};
use fission_util::sha256::Sha256;
use serde::Deserialize;

use crate::error::ProviderError;

/// What an installed provider declares about itself. Unknown keys are refused,
/// so a misspelled `sha256` cannot leave a provider silently unpinned.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub protocol: Vec<u32>,
    pub exec: Exec,
    /// Digest the executable must have, when the manifest pins one.
    #[serde(default)]
    pub sha256: Option<String>,
    pub namespaces: Vec<ManifestNamespace>,
    #[serde(default)]
    pub permissions: Permissions,
    #[serde(default)]
    pub limits: ManifestLimits,
}

/// The program to run.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    /// Absolute: Fission does not search `PATH` for a provider.
    pub path: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
}

/// A namespace the provider serves; `hello` must answer the same set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestNamespace {
    pub name: String,
    pub version: u32,
}

/// What the provider asks for (RFC 0001 section 6.3). Only `env` is applied
/// today; the rest is declared and reported as unconfined.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Permissions {
    pub network: Vec<serde_json::Value>,
    pub threads: bool,
    pub processes: bool,
    pub filesystem: Filesystem,
    /// Names of host environment variables the provider receives.
    pub env: Vec<String>,
}

/// Paths the provider asks to read and write.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filesystem {
    pub read: Vec<String>,
    pub write: Vec<String>,
}

/// Limits the manifest tightens or raises, within Fission's ceilings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManifestLimits {
    pub request_timeout_ms: Option<u64>,
    pub max_frame_bytes: Option<u32>,
}

/// An id is a file name: it cannot name a directory or hide.
fn is_plain_id(id: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c);
    id.chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id.chars().all(plain)
}

impl Manifest {
    /// Read the manifest `--provider` named: a path when the selector has a
    /// path separator or ends in `.json`, otherwise an id in `providers_dir`.
    pub fn resolve(selector: &str, providers_dir: Option<&Path>) -> Result<Self, ProviderError> {
        if selector.contains(['/', '\\']) || selector.ends_with(".json") {
            return Self::load(Path::new(selector));
        }
        let unavailable = |code, message| ProviderError::unavailable(selector, code, message);
        if !is_plain_id(selector) {
            return Err(unavailable(
                codes::INVALID_PARAMS,
                format!("`{selector}` is not a provider id ([a-z0-9][a-z0-9._-]*)"),
            ));
        }
        let Some(dir) = providers_dir else {
            return Err(unavailable(
                codes::NOT_FOUND,
                "this host has no providers directory; name the manifest by path".to_string(),
            ));
        };
        let manifest = Self::load(&dir.join(format!("{selector}.json")))?;
        if manifest.id != selector {
            return Err(unavailable(
                codes::INVALID_PARAMS,
                format!(
                    "the manifest `{selector}.json` declares the id `{}`",
                    manifest.id
                ),
            ));
        }
        Ok(manifest)
    }

    /// Read and validate the manifest at `path`.
    pub fn load(path: &Path) -> Result<Self, ProviderError> {
        let shown = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(|error| {
            ProviderError::unavailable(
                &shown,
                codes::NOT_FOUND,
                format!("cannot read the manifest: {error}"),
            )
        })?;
        let manifest: Self = serde_json::from_str(&text).map_err(|error| {
            ProviderError::unavailable(
                &shown,
                codes::INVALID_PARAMS,
                format!("invalid manifest: {error}"),
            )
        })?;
        manifest
            .validate()
            .map_err(|reason| ProviderError::unavailable(&shown, codes::INVALID_PARAMS, reason))?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), String> {
        if !is_plain_id(&self.id) {
            return Err(format!("`{}` is not a provider id", self.id));
        }
        if !self.protocol.contains(&VERSION_V1) {
            return Err(format!(
                "the manifest's protocol list lacks version {VERSION_V1}"
            ));
        }
        if !self.exec.path.is_absolute() {
            return Err("exec.path must be absolute".to_string());
        }
        if self.namespaces.is_empty() {
            return Err("the manifest serves no namespace".to_string());
        }
        if let Some(digest) = &self.sha256
            && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("sha256 must be 64 hexadecimal digits".to_string());
        }
        Ok(())
    }

    /// The executable's SHA-256 in lowercase hex, refused when it differs from
    /// the pinned one.
    pub fn verify_executable(&self) -> Result<String, ProviderError> {
        let unavailable = |code, message| ProviderError::unavailable(&self.id, code, message);
        let digest = digest_of(&self.exec.path).map_err(|error| {
            unavailable(
                codes::NOT_FOUND,
                format!("cannot read `{}`: {error}", self.exec.path.display()),
            )
        })?;
        match &self.sha256 {
            Some(pinned) if !pinned.eq_ignore_ascii_case(&digest) => Err(unavailable(
                codes::PERMISSION_DENIED,
                format!("the executable's sha256 is {digest}, not the pinned {pinned}"),
            )),
            _ => Ok(digest),
        }
    }
}

fn digest_of(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            return Ok(fission_util::hex::to_hex(&hasher.finalize()));
        }
        hasher.update(&chunk[..read]);
    }
}
