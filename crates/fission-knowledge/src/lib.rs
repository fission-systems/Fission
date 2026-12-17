//! Fission Knowledge Base consumer boundary.
//!
//! Wraps the independent `fission-kb` resolver so Fission analysis code does not
//! parse FPK2/generation artifacts directly. `FISSION_FKB_GENERATION` points at
//! a generation directory containing `generation.json`.

use std::path::{Path, PathBuf};

use fission_kb::error::Error as KbError;
use fission_kb::resolver::{
    FunctionFingerprint, FunctionMatch, KnowledgeResolver, ResolvedLayout, TypeResolution,
};
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_util::sha256::sha256;

/// Environment variable selecting the installed/workspace FKB generation.
pub const FKB_GENERATION_ENV: &str = "FISSION_FKB_GENERATION";

pub struct FissionKnowledge {
    resolver: KnowledgeResolver,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

impl FissionKnowledge {
    pub fn open(directory: &Path) -> Result<Self, KbError> {
        Ok(Self {
            resolver: KnowledgeResolver::open(directory)?,
        })
    }

    /// Load from `FISSION_FKB_GENERATION`; absent/empty means the optional FKB
    /// resource is not installed.
    pub fn from_env() -> Option<Result<Self, KbError>> {
        let value = std::env::var_os(FKB_GENERATION_ENV)?;
        if value.is_empty() {
            return None;
        }
        Some(Self::open(&PathBuf::from(value)))
    }

    pub fn resolver(&self) -> &KnowledgeResolver {
        &self.resolver
    }

    /// Identify function implementation candidates from raw function bytes.
    pub fn identify_function_bytes(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>, KbError> {
        let digest = sha256_hex(bytes);
        let fingerprint = FunctionFingerprint {
            code_sha256: Some(digest.clone()),
            normalized_code_sha256: Some(digest),
            size: u64::try_from(bytes.len()).ok(),
            symbol: None,
        };
        let mut matches = self.resolver.identify_function(&fingerprint, context)?;
        matches.retain(FunctionMatch::is_analysis_usable);
        Ok(matches)
    }

    /// Identify analysis-usable candidates from a consumer fingerprint.
    pub fn identify_function(
        &self,
        fingerprint: &FunctionFingerprint,
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>, KbError> {
        let mut matches = self.resolver.identify_function(fingerprint, context)?;
        matches.retain(FunctionMatch::is_analysis_usable);
        Ok(matches)
    }

    /// Resolve an analysis-usable type layout for a named type.
    pub fn resolve_type(
        &self,
        name: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        let mut resolution = self.resolver.resolve_type(name, context)?;
        if let Some(value) = resolution.as_mut() {
            value.layouts.retain(ResolvedLayout::is_analysis_usable);
            if value.layouts.is_empty() {
                return Ok(None);
            }
        }
        Ok(resolution)
    }

    pub fn resolve_prototype(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        let mut resolution = self.resolver.resolve_prototype(symbol, context)?;
        if let Some(value) = resolution.as_mut() {
            value.layouts.retain(ResolvedLayout::is_analysis_usable);
            if value.layouts.is_empty() {
                return Ok(None);
            }
        }
        Ok(resolution)
    }
}

/// Build an x86-64 Linux System V target context for the current FKB fixture.
pub fn x86_64_linux_target() -> TargetContext {
    TargetContext {
        architecture: "x86_64".to_owned(),
        os: "linux".to_owned(),
        binary_format: "elf".to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: "LP64".to_owned(),
        abi_ref: "abi:sysv-amd64".to_owned(),
    }
}

/// Context helper for a C consumer on x86-64 Linux.
pub fn c_consumer_context() -> ConsumerContext {
    ConsumerContext::new("c", x86_64_linux_target())
}
