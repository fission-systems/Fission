//! Pluggable codegen backend contract and Backend C (P-code interpreter).

pub mod interpreter;
pub mod llvm_ir;
pub mod native;

use serde::Serialize;

use crate::diagnostic::CompilerError;
use crate::semantic_ir::SemanticModule;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OptLevel {
    O0,
    O1,
    O2,
    O3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    /// V0: IR structural & type validation passed.
    V0Structural,
    /// V1: concrete execution passed on checked inputs.
    V1Concrete,
    /// V2: differential agreement against an independent oracle.
    V2Differential,
    /// V3: bit-vector solver proved equivalence within the stated model.
    V3SmtValidated,
    /// V4: independently kernel-checked formal proof (not yet wired here).
    V4Formal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    PcodeJson,
    ObjectFile,
    LlvmIr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendCapabilities {
    pub supports_execution: bool,
    pub supports_object_emission: bool,
    pub supports_llvm_ir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodegenOptions {
    pub target: String,
    pub optimization: OptLevel,
    pub emit: ArtifactKind,
}

impl Default for CodegenOptions {
    fn default() -> Self {
        Self {
            target: "pcode-virtual".to_string(),
            optimization: OptLevel::O0,
            emit: ArtifactKind::PcodeJson,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompilationEvidence {
    pub level: VerificationLevel,
    pub note: String,
    pub checked_runs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompiledArtifact {
    pub backend: &'static str,
    pub kind: ArtifactKind,
    pub bytes: Vec<u8>,
    pub evidence: CompilationEvidence,
}

/// Target-independent backend interface. LLVM and Native backends remain
/// optional implementations of this trait; Fission's semantics never depend on
/// any one backend.
pub trait CodegenBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> BackendCapabilities;
    fn compile(
        &self,
        module: &SemanticModule,
        options: &CodegenOptions,
    ) -> Result<CompiledArtifact, CompilerError>;
}
