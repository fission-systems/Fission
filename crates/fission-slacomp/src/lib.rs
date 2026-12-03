//! Fission's SLEIGH compiler: `.slaspec` source to a `.sla` image.
mod base;
mod compiler;
mod num;
mod sleigh;

pub use compiler::slacompmain::main as slacomp_main;
pub use compiler::SleighCompile;
