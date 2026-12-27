//! Fission-owned compiler IR, strict source frontend, P-code lowering, and
//! backend interfaces (COMP-01).
//!
//! Keeps source-level semantic ownership in Fission via [`SemanticContract`]
//! and [`SemanticModule`] (L2), lowers to validated
//! [`fission_pcode_ir::PcodeFunction`] (L1), executes through the P-code
//! interpreter backend (Backend C), and validates loop-free equivalences with
//! `fission-solver` (V3).

#![forbid(unsafe_code)]

pub mod backend;
pub mod diagnostic;
pub mod driver;
pub mod frontend;
pub mod lowering;
pub mod semantic_ir;
pub mod validation;

pub use backend::interpreter::{
    DEFAULT_CALL_DEPTH_LIMIT, DEFAULT_STEP_BUDGET, ExecOutcome, InterpreterBackend, execute_pcode,
};
pub use backend::llvm_ir::{LlvmIrBackend, compile_ir_text_to_object, emit_llvm_ir, find_clang};
pub use backend::native::{NativeBackend, NativeTarget, emit_native_object};
pub use backend::{
    ArtifactKind, BackendCapabilities, CodegenBackend, CodegenOptions, CompilationEvidence,
    CompiledArtifact, OptLevel, VerificationLevel,
};
pub use diagnostic::{CompilerError, Diagnostic, DiagnosticSeverity, Span};
pub use driver::{CompilationOutput, Compiler};
pub use frontend::compile_c_to_ir;
pub use lowering::{LoweredFunction, LoweredModule, lower_module_to_pcode};
pub use semantic_ir::{
    AggregateKind, BinOp, BlockId, DataLayout, FloatPolicy, FnSignature, GlobalReloc, GlobalVar,
    IntegerModel, MemoryModel, PointeeKind, ScalarType, SemanticBlock, SemanticContract,
    SemanticFunction, SemanticModule, SemanticOp, SemanticParam, SemanticTerminator, StructField,
    StructLayout, UbPolicy, UnOp, ValueId, align_up_u32, encode_scalar_bytes, validate_module,
};
pub use validation::{
    EquivalenceVerdict, SolverCheckReport, SymbolicOutcome, prove_equivalent_functions,
};
