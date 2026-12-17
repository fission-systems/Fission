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
pub use fission_kb::target::{ConsumerContext, TargetContext};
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
        // Raw function bytes only provide the raw code hash. Relocation
        // normalization requires a caller-supplied relocation mask and must
        // supply normalized_code_sha256 separately.
        let digest = sha256_hex(bytes);
        let fingerprint = FunctionFingerprint {
            code_sha256: Some(digest),
            normalized_code_sha256: None,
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

/// Binary target facts extracted by Fission's loader for ConsumerContext.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinaryTargetFacts<'a> {
    pub format: &'a str,
    pub arch_spec: &'a str,
    pub processor: Option<&'a str>,
    pub bitness: Option<u8>,
    pub endian: Option<&'a str>,
    pub abi: Option<&'a str>,
}

/// Build an FKB ConsumerContext from loaded binary facts. Returns None when the
/// target/ABI combination cannot be determined for FKB applicability matching;
/// callers must defer FKB knowledge application in that case.
pub fn consumer_context_from_binary_facts(
    facts: &BinaryTargetFacts<'_>,
) -> Option<ConsumerContext> {
    let format = facts.format.trim().to_ascii_uppercase();
    let (binary_format, os) = match format.as_str() {
        value if value.starts_with("ELF") => ("elf", "linux"),
        value if value.starts_with("PE") => ("pe", "windows"),
        value if value.starts_with("MACH-O") || value.starts_with("MACHO") => ("macho", "darwin"),
        _ => return None,
    };
    let arch_spec_parts: Vec<&str> = facts.arch_spec.split(':').collect();
    let spec_processor = arch_spec_parts.first().copied().unwrap_or("");
    let spec_bits = arch_spec_parts
        .get(2)
        .and_then(|part| part.parse::<u8>().ok());
    let processor = facts
        .processor
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(spec_processor)
        .trim()
        .to_ascii_lowercase();
    let bitness = facts.bitness.or(spec_bits)?;
    let endian_raw = facts
        .endian
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| arch_spec_parts.get(1).copied().unwrap_or(""));
    let endianness = match endian_raw.trim().to_ascii_uppercase().as_str() {
        "LE" | "LITTLE" => "little",
        "BE" | "BIG" => "big",
        _ => return None,
    };
    let architecture = match (processor.as_str(), bitness) {
        (p, 64) if p.starts_with("x86") || p == "amd64" => "x86_64",
        (p, 32) if p.starts_with("x86") => "x86",
        (p, 64) if p == "aarch64" || p == "arm64" => "aarch64",
        (p, 32) if p.starts_with("arm") => "arm",
        (p, 64) if p.starts_with("riscv") => "riscv64",
        _ => return None,
    };
    let data_model = if bitness == 64 {
        if architecture == "x86_64" && os == "windows" {
            "LLP64"
        } else {
            "LP64"
        }
    } else if bitness == 32 {
        "ILP32"
    } else {
        return None;
    };
    let abi_ref = match (architecture, os, bitness) {
        ("x86_64", "linux", 64) => "abi:sysv-amd64",
        ("x86_64", "windows", 64) => "abi:ms-x64",
        ("x86_64", "darwin", 64) => "abi:darwin-x86_64",
        ("aarch64", "linux", 64) => "abi:aapcs64",
        ("aarch64", "darwin", 64) => "abi:darwin-arm64",
        ("arm", "linux", 32) => "abi:aapcs32",
        ("x86", "linux", 32) => "abi:sysv-i386",
        ("x86", "windows", 32) => "abi:ms-x86",
        ("riscv64", "linux", 64) => "abi:lp64d",
        _ => return None,
    };
    let target = TargetContext {
        architecture: architecture.to_owned(),
        os: os.to_owned(),
        binary_format: binary_format.to_owned(),
        endianness: endianness.to_owned(),
        pointer_width: u64::from(bitness),
        data_model: data_model.to_owned(),
        abi_ref: abi_ref.to_owned(),
    };
    Some(ConsumerContext::new("c", target))
}
