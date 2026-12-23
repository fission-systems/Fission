use fission_midend_core::ir::{
    ArgForwardingRelation, CallEdgeKind, CallTargetProvenance, CallTargetRef, ProcedureCallShape,
    ProcedureControlEffect, ProcedureMemoryEffect, ProcedureReturnShape, ProcedureStackEffect,
    ProcedureSummary, SummarySoundness, WrapperClass, WrapperContractionProof,
    parse_call_target_address,
};
use fission_midend_prehir::{PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};

fn summary_seed(target: &str) -> CallTargetRef {
    if let Some(address) = parse_call_target_address(target) {
        return CallTargetRef {
            address: Some(address),
            symbol: target.to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 160,
        };
    }
    CallTargetRef {
        address: None,
        symbol: target.to_string(),
        provenance: CallTargetProvenance::Reference,
        edge_kind: CallEdgeKind::Reference,
        confidence: 128,
    }
}

pub fn summarize_wrapper_hir_function(func: &PreHirFunction) -> Option<ProcedureSummary> {
    let (target, wrapper_class, forwarded_param_indices, confidence) = match func.body.as_slice() {
        [PreHirStmt::Return(Some(PreHirExpr::Call { target, args, .. }), _)] => {
            let forwarded = args
                .iter()
                .map(|arg| match arg {
                    PreHirExpr::Var(name)
                    | PreHirExpr::AddressOfGlobal(name)
                    | PreHirExpr::AddressOfLocal(name) => {
                        func.params.iter().position(|param| param.name == *name)
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            (
                summary_seed(target),
                WrapperClass::TailForwarder,
                forwarded,
                96,
            )
        }
        [
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(temp),
                rhs: PreHirExpr::Call { target, args, .. },
                ..
            },
            PreHirStmt::Return(Some(PreHirExpr::Var(ret)), _),
        ] if temp == ret => {
            let forwarded = args
                .iter()
                .map(|arg| match arg {
                    PreHirExpr::Var(name)
                    | PreHirExpr::AddressOfGlobal(name)
                    | PreHirExpr::AddressOfLocal(name) => {
                        func.params.iter().position(|param| param.name == *name)
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            (
                summary_seed(target),
                WrapperClass::PureAdapter,
                forwarded,
                88,
            )
        }
        _ => return None,
    };

    Some(ProcedureSummary {
        control_effect: ProcedureControlEffect::Returns,
        memory_effect: ProcedureMemoryEffect::Unknown,
        stack_effect: ProcedureStackEffect::Unknown,
        return_shape: ProcedureReturnShape::ForwardedCallResult(target.clone()),
        arg_forwarding: ArgForwardingRelation {
            forwarded_param_indices: forwarded_param_indices.clone(),
        },
        call_shape: ProcedureCallShape::SingleTailWrapper,
        wrapper_contraction: Some(WrapperContractionProof {
            wrapper_class,
            target,
            arg_forwarding: ArgForwardingRelation {
                forwarded_param_indices,
            },
            confidence,
        }),
    })
}

pub fn summary_soundness_for_wrapper(summary: &ProcedureSummary) -> SummarySoundness {
    if summary.wrapper_contraction.is_some() {
        SummarySoundness::Optimistic
    } else {
        SummarySoundness::Pessimistic
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::CallingConvention;
    use fission_midend_core::ir::NirType;
    use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt};

    fn empty_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: NirType::Unknown,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    #[test]
    fn summarize_wrapper_hir_function_detects_tail_forwarder() {
        let func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "wrapper".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![empty_binding("param_1")],
            locals: vec![],
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Call {
                    origin: None,
                    target: "sub_140010000".to_string(),
                    args: vec![PreHirExpr::Var("param_1".to_string())],
                    ty: NirType::Unknown,
                }),
                Default::default(),
            )],
            calling_convention: CallingConvention::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };
        let summary = summarize_wrapper_hir_function(&func).expect("summary");
        assert_eq!(summary.call_shape, ProcedureCallShape::SingleTailWrapper);
        assert_eq!(
            summary
                .wrapper_contraction
                .as_ref()
                .map(|proof| proof.wrapper_class),
            Some(WrapperClass::TailForwarder)
        );
        assert_eq!(summary.arg_forwarding.forwarded_param_indices, vec![0]);
    }
}
