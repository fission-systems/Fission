//! Bootstrap x86 preview tests, split by topic.

use super::*;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

mod branch_targets;
mod build_stats_and_conditions;
mod call_result_joins;
mod entry_and_branchind;
mod rdata_literals;
mod tail_calls_and_call_args;
mod x86_registers;
