//! Address-keyed CFG snapshots for Ghidra parity and regression fixtures.

use super::{CfgError, CfgResult};
use crate::{PcodeFunction, PcodeOpcode};
use serde::{Deserialize, Serialize};

/// Directed CFG edge keyed by basic-block start addresses.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressEdge {
    /// Source block start address of the edge.
    pub from: u64,
    /// Destination block start address of the edge.
    pub to: u64,
}

/// Canonical CFG snapshot used by parity harnesses and checked-in fixtures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressCfgSnapshot {
    /// Name of the CFG construction model that produced this snapshot.
    pub model: String,
    /// Address of the function's entry block.
    pub function_address: u64,
    /// Start addresses of the function's basic blocks.
    pub block_starts: Vec<u64>,
    /// Directed edges between basic blocks.
    pub edges: Vec<AddressEdge>,
    /// Start addresses of blocks that exit the function.
    pub exit_blocks: Vec<u64>,
}

impl AddressCfgSnapshot {
    /// Build a CFG snapshot from p-code using the basic-block successor rules.
    pub fn from_pcode_cfg_builder(func: &PcodeFunction) -> CfgResult<Self> {
        if func.blocks.is_empty() {
            return Err(CfgError::NoEntryPoint);
        }

        let space_numbering = crate::space::PcodeSpaceNumbering::detect(func);
        let block_starts = func
            .blocks
            .iter()
            .map(|block| block.start_address)
            .collect::<Vec<_>>();
        let known_starts = block_starts
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>();
        let mut snapshot = Self {
            model: "pcode_cfg_builder".to_string(),
            function_address: block_starts[0],
            block_starts,
            edges: Vec::new(),
            exit_blocks: Vec::new(),
        };

        for (index, block) in func.blocks.iter().enumerate() {
            let has_branch = block
                .ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::Branch));
            let has_cbranch = block
                .ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::CBranch));
            let has_branch_ind = block
                .ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::BranchInd));
            let has_return = block
                .ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::Return));

            if has_return || has_branch_ind {
                snapshot.exit_blocks.push(block.start_address);
            }

            for op in &block.ops {
                match op.opcode {
                    PcodeOpcode::Branch => {
                        if let Some(target) = branch_target(op, space_numbering)
                            && known_starts.contains(&target)
                        {
                            snapshot.edges.push(AddressEdge {
                                from: block.start_address,
                                to: target,
                            });
                        }
                    }
                    PcodeOpcode::CBranch => {
                        if let Some(target) = branch_target(op, space_numbering)
                            && known_starts.contains(&target)
                        {
                            snapshot.edges.push(AddressEdge {
                                from: block.start_address,
                                to: target,
                            });
                        }
                        if let Some(next) = func.blocks.get(index + 1) {
                            snapshot.edges.push(AddressEdge {
                                from: block.start_address,
                                to: next.start_address,
                            });
                        }
                    }
                    PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::Return
                    | PcodeOpcode::BranchInd => {}
                    _ => {}
                }
            }

            if !has_branch
                && !has_return
                && !has_cbranch
                && !has_branch_ind
                && let Some(next) = func.blocks.get(index + 1)
            {
                snapshot.edges.push(AddressEdge {
                    from: block.start_address,
                    to: next.start_address,
                });
            }
        }

        snapshot.canonicalize();
        Ok(snapshot)
    }

    /// Build a CFG snapshot from p-code using structuring successor edges.
    pub fn from_pcode_structuring(func: &PcodeFunction) -> Self {
        Self::from_structuring_edges("pcode_structuring", func)
    }

    /// Sort and deduplicate the snapshot's block starts, edges, and exit blocks.
    pub fn canonicalize(&mut self) {
        self.block_starts.sort_unstable();
        self.block_starts.dedup();
        self.edges.sort_unstable();
        self.edges.dedup();
        self.exit_blocks.sort_unstable();
        self.exit_blocks.dedup();
    }

    fn from_structuring_edges(model: &str, func: &PcodeFunction) -> Self {
        let edges = crate::block_cfg::structuring_cfg_edges(func);
        let mut snapshot = Self {
            model: model.to_string(),
            function_address: func
                .blocks
                .first()
                .map(|block| block.start_address)
                .unwrap_or(0),
            block_starts: func
                .blocks
                .iter()
                .map(|block| block.start_address)
                .collect(),
            edges,
            exit_blocks: func
                .blocks
                .iter()
                .filter(|block| {
                    block.ops.iter().any(|op| {
                        matches!(
                            op.opcode,
                            crate::PcodeOpcode::Return | crate::PcodeOpcode::BranchInd
                        )
                    })
                })
                .map(|block| block.start_address)
                .collect(),
        };
        snapshot.canonicalize();
        snapshot
    }
}

fn branch_target(op: &crate::PcodeOp, numbering: crate::space::PcodeSpaceNumbering) -> Option<u64> {
    op.inputs
        .first()
        .and_then(|vn| crate::block_cfg::branch_target_address(vn, numbering))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PcodeBasicBlock, PcodeOp, PcodeOpcode, Varnode};

    fn const_vn(val: u64) -> Varnode {
        Varnode {
            space_id: 0,
            offset: val,
            size: 8,
            is_constant: true,
            constant_val: val as i64,
        }
    }

    fn branch_op(address: u64, target: u64) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Branch,
            address,
            output: None,
            inputs: vec![const_vn(target)],
            asm_mnemonic: None,
        }
    }

    fn ret_op(address: u64) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Return,
            address,
            output: None,
            inputs: vec![],
            asm_mnemonic: None,
        }
    }

    #[test]
    fn address_cfg_snapshot_exports_sorted_unique_edges() {
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops: vec![branch_op(0x1000, 0x1020)],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![branch_op(0x1010, 0x1020)],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![ret_op(0x1020)],
                },
            ],
        };

        let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(&func).expect("cfg");
        assert_eq!(snapshot.block_starts, vec![0x1000, 0x1010, 0x1020]);
        assert_eq!(
            snapshot.edges,
            vec![
                AddressEdge {
                    from: 0x1000,
                    to: 0x1020
                },
                AddressEdge {
                    from: 0x1010,
                    to: 0x1020
                }
            ]
        );
        assert_eq!(snapshot.exit_blocks, vec![0x1020]);
    }

    #[test]
    fn address_cfg_snapshot_preserves_branch_fallthrough_and_calls() {
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1000,
                        output: None,
                        inputs: vec![const_vn(0x1020)],
                        asm_mnemonic: None,
                    }],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Call,
                        address: 0x1010,
                        output: None,
                        inputs: vec![const_vn(0x2000)],
                        asm_mnemonic: None,
                    }],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![ret_op(0x1020)],
                },
            ],
        };

        let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(&func).expect("cfg");
        assert_eq!(
            snapshot.edges,
            vec![
                AddressEdge {
                    from: 0x1000,
                    to: 0x1010,
                },
                AddressEdge {
                    from: 0x1000,
                    to: 0x1020,
                },
                AddressEdge {
                    from: 0x1010,
                    to: 0x1020,
                },
            ]
        );
    }

    #[test]
    fn address_cfg_snapshot_handles_call_branch_branchind_and_ram_targets() {
        let ram_target = Varnode {
            space_id: 3,
            offset: 0x1020,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let reg_target = Varnode {
            space_id: 4,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops: vec![
                        PcodeOp {
                            seq_num: 0,
                            opcode: PcodeOpcode::Call,
                            address: 0x1000,
                            output: None,
                            inputs: vec![const_vn(0x2000)],
                            asm_mnemonic: None,
                        },
                        PcodeOp {
                            seq_num: 1,
                            opcode: PcodeOpcode::Branch,
                            address: 0x1005,
                            output: None,
                            inputs: vec![ram_target],
                            asm_mnemonic: None,
                        },
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::BranchInd,
                        address: 0x1010,
                        output: None,
                        inputs: vec![reg_target],
                        asm_mnemonic: None,
                    }],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![ret_op(0x1020)],
                },
            ],
        };

        let snapshot = AddressCfgSnapshot::from_pcode_cfg_builder(&func).expect("cfg");
        assert_eq!(
            snapshot.edges,
            vec![AddressEdge {
                from: 0x1000,
                to: 0x1020,
            }],
            "Call+Branch must jump only to Branch target; BranchInd must not fall through"
        );
        assert_eq!(snapshot.exit_blocks, vec![0x1010, 0x1020]);
    }
}
