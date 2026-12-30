//! Backend B: native RV64I / AArch64 code generation into ELF64 relocatable
//! objects, with no external assembler.
//!
//! The code is unoptimized: every value lives in a stack slot. Null accesses,
//! division by zero and signed division overflow trap, as in the interpreter.

mod aarch64;
mod asm;
#[allow(dead_code, unused_imports)] // until the backends emit by form
mod declared;
mod elf;
#[cfg(test)]
mod forms;
mod lower;
mod riscv64;
mod sleigh;
#[allow(dead_code)] // until the backends emit by form
mod tables;
#[cfg(test)]
mod template_gates;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::SemanticModule;

use super::{
    ArtifactKind, BackendCapabilities, CodegenBackend, CodegenOptions, CompilationEvidence,
    CompiledArtifact, VerificationLevel,
};

/// An instruction set the native backend encodes. Objects use the bare-metal
/// ELF ABI: LP64 (soft float) on RISC-V, AAPCS64 on Arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeTarget {
    Riscv64,
    Aarch64,
}

impl NativeTarget {
    pub fn parse(target: &str) -> Option<Self> {
        match target {
            "riscv64" | "riscv64-unknown-elf" => Some(Self::Riscv64),
            "aarch64" | "aarch64-unknown-elf" => Some(Self::Aarch64),
            _ => None,
        }
    }
}

/// Compile `module` into a relocatable ELF64 object for `target`.
pub fn emit_native_object(
    module: &SemanticModule,
    target: NativeTarget,
) -> Result<Vec<u8>, CompilerError> {
    let no_encoder = |why| {
        CompilerError::single(Diagnostic::error(
            "NATIVE_ENCODING",
            why,
            Span::synthetic(&module.name),
        ))
    };
    let object = match target {
        NativeTarget::Riscv64 => {
            lower::assemble(module, riscv64::Riscv64::new().map_err(no_encoder)?)
        }
        NativeTarget::Aarch64 => {
            lower::assemble(module, aarch64::Aarch64::new().map_err(no_encoder)?)
        }
    }?;
    Ok(object.write())
}

#[derive(Default)]
pub struct NativeBackend;

impl CodegenBackend for NativeBackend {
    fn name(&self) -> &'static str {
        "fission-native"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_execution: false,
            supports_object_emission: true,
            supports_llvm_ir: false,
        }
    }

    fn compile(
        &self,
        module: &SemanticModule,
        options: &CodegenOptions,
    ) -> Result<CompiledArtifact, CompilerError> {
        let error = |code: &str, message: String| {
            CompilerError::single(Diagnostic::error(
                code,
                message,
                Span::synthetic(&module.name),
            ))
        };
        let target = NativeTarget::parse(&options.target).ok_or_else(|| {
            error(
                "NATIVE_UNSUPPORTED_TARGET",
                format!(
                    "native code generation supports `riscv64` and `aarch64`, not `{}`",
                    options.target
                ),
            )
        })?;
        if options.emit != ArtifactKind::ObjectFile {
            return Err(error(
                "NATIVE_UNSUPPORTED_EMIT",
                "the native backend emits object files only".to_string(),
            ));
        }
        Ok(CompiledArtifact {
            backend: self.name(),
            kind: ArtifactKind::ObjectFile,
            bytes: emit_native_object(module, target)?,
            evidence: CompilationEvidence {
                level: VerificationLevel::V0Structural,
                note: "unoptimized native object from V0-validated SemanticModule".to_string(),
                checked_runs: 0,
            },
        })
    }
}
