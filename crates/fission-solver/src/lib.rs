#![forbid(unsafe_code)]

// Feature unification only (ADR 0042).
use fission_workspace_hack as _;

pub mod aig;
pub mod arith;
pub mod ast;
pub mod cnf;
pub mod equations;
mod expr_dag;
pub mod known_bits;
pub mod oracle;
pub mod preprocess;
pub mod range;
pub mod record;
pub mod sat;
pub mod simd;
pub mod simplify;
pub mod smtlib;
pub mod solver;
pub mod theory;
pub mod validate;

pub use ast::*;
pub use solver::*;
pub use validate::*;
