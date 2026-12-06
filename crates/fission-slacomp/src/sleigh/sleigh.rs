// Modified for Fission from kuna's decompiler/crates/kuna-sleigh/src/sleigh.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Instruction decoding and p-code generation, from
//! `decompiler/cpp/sleigh.{hh,cc}` and the parser portions of `context.{hh,cc}`.
//!
//! [`Sleigh`] combines specification state, a loader, context values and reusable
//! parser and p-code arenas. Parser nodes use indices into a state vector;
//! walkers retain the current node and breadcrumb path.
//!
//! Walkers implement the symbol and pattern-expression interfaces while
//! borrowing the symbol table. Constructor references identify the resolved
//! constructor without retaining mutable references into its table.
//!
//! Loaders, context state and caches use interior mutability so the translation
//! methods can take `&self`. Checked-out parser contexts use distinct storage,
//! including nested `inst_next2` and delay-slot decodes.
