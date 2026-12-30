//! High-level `Compiler` pipeline driver.

use crate::backend::{CodegenBackend, CodegenOptions, CompiledArtifact, OptLevel};
use crate::diagnostic::CompilerError;
use crate::frontend::c::compile_c_to_ir;
use crate::lowering::pcode::{LoweredModule, lower_module_to_pcode};
use crate::semantic_ir::{SemanticContract, SemanticModule};

/// Target- and backend-independent compilation result holding every IR stage
/// produced so far plus the backend artifact.
pub struct CompilationOutput {
    pub semantic: SemanticModule,
    pub pcode: LoweredModule,
    pub artifact: CompiledArtifact,
}

/// Fission compiler pipeline driver.
pub struct Compiler {
    contract: SemanticContract,
    options: CodegenOptions,
}

impl Default for Compiler {
    fn default() -> Self {
        Self::new()
    }
}

impl Compiler {
    pub fn new() -> Self {
        Self {
            contract: SemanticContract::default(),
            options: CodegenOptions::default(),
        }
    }

    pub fn contract(mut self, contract: SemanticContract) -> Self {
        self.contract = contract;
        self
    }

    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.options.target = target.into();
        self
    }

    pub fn optimization(mut self, level: OptLevel) -> Self {
        self.options.optimization = level;
        self
    }

    pub fn emit(mut self, kind: crate::backend::ArtifactKind) -> Self {
        self.options.emit = kind;
        self
    }

    pub fn compile_c(
        &self,
        file: &str,
        source: &str,
        backend: &dyn CodegenBackend,
    ) -> Result<CompilationOutput, CompilerError> {
        let semantic = compile_c_to_ir(file, source, self.contract)?;
        let pcode = lower_module_to_pcode(&semantic)?;
        let artifact = backend.compile(&semantic, &self.options)?;
        Ok(CompilationOutput {
            semantic,
            pcode,
            artifact,
        })
    }
}
