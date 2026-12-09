//! Loop structuring free functions (`try_lower_while`, for, do-while, infloop, subgraph).
//!
//! Entry points take [`crate::host::StructuringHost`]. Production host is
//! `PreviewBuilder` in `fission-pcode`.

mod cond_prefix;
mod control_rewrite;
mod do_while;
mod for_loop;
mod simple_loops;
mod subgraph;
#[cfg(test)]
pub(crate) mod tests;
mod while_loop;

pub use self::do_while::lower_do_while_region;
pub use self::do_while::try_lower_multiblock_dowhile;
pub use self::for_loop::try_lower_for;
pub use self::simple_loops::try_lower_dowhile;
pub use self::simple_loops::try_lower_infloop;
pub use self::simple_loops::try_lower_infloop_with_break;
pub use self::subgraph::lower_loop_body_subgraph;
pub use self::subgraph::try_lower_multiblock_infloop;
pub use self::subgraph::try_lower_single_exit_loop;
pub use self::while_loop::try_lower_rotated_while;
pub use self::while_loop::try_lower_while;
