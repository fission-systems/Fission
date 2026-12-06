//! Pcode optimizer - applies optimization rules directly to Pcode IR
//!
//! This is more accurate than string-based C code optimization because:
//! 1. No parsing ambiguity
//! 2. Full type information preserved
//! 3. Can optimize before high-level C constructs are generated
//! 4. Matches Ghidra's own optimization framework

use super::passes::def_use::OpRef;
use super::passes::{
    CommonSubexpressionEliminator, CopyPropagator, DeadCodeEliminator, DefUseTracker,
    LoopHeaderTempCoalescer, SubvariableFlowOptimizer, function_unique_space_id,
    space_has_observable_storage,
};
use super::rules::OptimizationRules;
use crate::pcode::{IntrinsicRegistry, IntrinsicScope, PcodeFunction, PcodeOpcode, Varnode};

/// Configuration for Pcode optimization
#[derive(Debug, Clone)]
pub struct PcodeOptimizerConfig {
    pub enable_constant_folding: bool,
    pub enable_identity_removal: bool,
    pub enable_algebraic_simplification: bool,
    pub enable_dead_code_elimination: bool,
    pub enable_cse: bool,
    pub enable_copy_propagation: bool,
    pub enable_loop_header_temp_coalescing: bool,
    pub enable_subvariable_flow: bool,
}

impl Default for PcodeOptimizerConfig {
    fn default() -> Self {
        Self {
            enable_constant_folding: true,
            enable_identity_removal: true,
            enable_algebraic_simplification: true,
            enable_dead_code_elimination: true,
            enable_cse: true,
            enable_copy_propagation: true,
            enable_loop_header_temp_coalescing: true,
            enable_subvariable_flow: true,
        }
    }
}

/// Main Pcode optimizer
pub struct PcodeOptimizer {
    config: PcodeOptimizerConfig,
    modified: bool,
    pub(super) rules: OptimizationRules,
    dead_code_eliminator: DeadCodeEliminator,
    def_use_tracker: DefUseTracker,
    cse: CommonSubexpressionEliminator,
    copy_propagator: CopyPropagator,
    loop_header_temp_coalescer: LoopHeaderTempCoalescer,
    subvariable_flow: SubvariableFlowOptimizer,
    /// Version-scoped userop contracts consulted by dead-code elimination. `None` keeps every
    /// `CallOther` a conservative barrier.
    intrinsics: Option<(IntrinsicRegistry, IntrinsicScope)>,
    /// Storage locations live on function exit (for example, ABI return registers
    /// whose reads are implicit on `RETURN`).
    live_out_varnodes: Vec<Varnode>,
}

impl PcodeOptimizer {
    pub fn new(config: PcodeOptimizerConfig) -> Self {
        Self {
            config,
            modified: false,
            rules: OptimizationRules::new(),
            def_use_tracker: DefUseTracker::new(),
            dead_code_eliminator: DeadCodeEliminator::new(),
            cse: CommonSubexpressionEliminator::new(),
            copy_propagator: CopyPropagator::new(),
            loop_header_temp_coalescer: LoopHeaderTempCoalescer::new(),
            subvariable_flow: SubvariableFlowOptimizer::new(),
            intrinsics: None,
            live_out_varnodes: Vec::new(),
        }
    }

    /// Preserve `varnodes` as live-out storage at function exits (`RETURN` and tail branches).
    #[must_use]
    pub fn with_live_out_varnodes(mut self, varnodes: Vec<Varnode>) -> Self {
        self.live_out_varnodes = varnodes;
        self
    }

    /// Mark compiler-spec byte ranges in register space live on function exit.
    #[must_use]
    pub fn with_register_live_out_ranges(self, ranges: &[(u64, u32)]) -> Self {
        self.with_live_out_varnodes(
            ranges
                .iter()
                .map(|&(offset, size)| Varnode {
                    space_id: crate::space::REGISTER_SPACE_ID,
                    offset,
                    size,
                    is_constant: false,
                    constant_val: 0,
                })
                .collect(),
        )
    }

    /// Let dead-code elimination consult `registry` for `CallOther` ops.
    ///
    /// The registry's own scope (language + `.sla` version) is the scope every op is checked
    /// against, so ops lifted under another language or specification version stay barriers.
    #[must_use]
    pub fn with_intrinsics(mut self, registry: IntrinsicRegistry) -> Self {
        let scope = registry.scope().clone();
        self.intrinsics = Some((registry, scope));
        self
    }

    /// Optimize a Pcode function (may run multiple passes)
    pub fn optimize(&mut self, func: &mut PcodeFunction) -> usize {
        func.validate()
            .expect("PcodeOptimizer received structurally invalid P-code");

        let mut total_changes = 0;
        let max_passes = 10;

        for pass in 0..max_passes {
            self.modified = false;

            // Build def-use chains and compute NZ masks
            self.def_use_tracker
                .build_with_live_outs(func, &self.live_out_varnodes);

            // Pass 1: Constant folding & algebraic simplification
            if self.config.enable_constant_folding || self.config.enable_algebraic_simplification {
                self.optimize_arithmetic(func);
            }

            // Pass 2: Single-use COPY/CAST propagation
            self.def_use_tracker
                .build_with_live_outs(func, &self.live_out_varnodes);
            if self.config.enable_copy_propagation {
                if self.copy_propagator.eliminate(func, &self.def_use_tracker) {
                    self.modified = true;
                }
            }

            // Pass 3: Loop-header temp coalescing for MULTIEQUAL forwarding
            self.def_use_tracker
                .build_with_live_outs(func, &self.live_out_varnodes);
            if self.config.enable_loop_header_temp_coalescing {
                if self
                    .loop_header_temp_coalescer
                    .eliminate(func, &self.def_use_tracker)
                {
                    self.modified = true;
                }
            }

            // Pass 4: Common Subexpression Elimination (CSE)
            if self.config.enable_cse {
                if self.cse.eliminate(func) {
                    self.modified = true;
                }
            }

            // Pass 5: Identity operation removal
            if self.config.enable_identity_removal {
                self.remove_identity_ops(func);
            }

            // Pass 6: Subvariable Flow Filtering
            if self.config.enable_subvariable_flow {
                self.def_use_tracker
                    .build_with_live_outs(func, &self.live_out_varnodes);
                if self.subvariable_flow.eliminate(func, &self.def_use_tracker) {
                    self.modified = true;
                }
            }

            // Pass 7: Dead code elimination
            if self.config.enable_dead_code_elimination {
                self.dead_code_eliminator.eliminate_with_context(
                    func,
                    &mut self.modified,
                    self.intrinsics
                        .as_ref()
                        .map(|(registry, scope)| (registry, scope)),
                    &self.live_out_varnodes,
                );
            }

            if !self.modified {
                eprintln!(
                    "[PcodeOptimizer] Converged after {} passes ({} total changes)",
                    pass + 1,
                    total_changes
                );
                break;
            }

            total_changes += 1;
        }

        func.validate()
            .expect("PcodeOptimizer produced structurally invalid P-code");

        total_changes
    }

    /// Optimize arithmetic operations
    fn optimize_arithmetic(&mut self, func: &mut PcodeFunction) {
        let mut modifications = Vec::new();

        for (block_idx, block) in func.blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                // Use try_optimize_with_tracker which includes all rules
                if let Some(optimized) = self.rules.try_optimize_with_tracker_at(
                    op,
                    OpRef { block_idx, op_idx },
                    &self.def_use_tracker,
                    func,
                ) {
                    modifications.push((block_idx, op_idx, optimized));
                }
            }
        }

        if !modifications.is_empty() {
            self.modified = true;
            for (block_idx, op_idx, new_op) in modifications {
                func.blocks[block_idx].ops[op_idx] = new_op;
            }
        }
    }

    /// Remove identity operations (COPY x -> x, etc.)
    fn remove_identity_ops(&mut self, func: &mut PcodeFunction) {
        let unique_space_id = function_unique_space_id(func);
        for block in &mut func.blocks {
            let original_len = block.ops.len();

            block.ops.retain(|op| {
                // Remove COPY where output == input
                if op.opcode == PcodeOpcode::Copy && op.inputs.len() == 1 {
                    if let Some(out) = &op.output {
                        if &op.inputs[0] == out
                            && !space_has_observable_storage(out.space_id, unique_space_id)
                        {
                            return false; // Remove this op
                        }
                    }
                }
                true
            });

            if block.ops.len() < original_len {
                self.modified = true;
            }
        }
    }
}
