use anyhow::Result;

use crate::compiler::{CompiledOpTpl, CompiledTemplateSource};
use crate::runtime::{RuntimeExecutionDetails, RuntimeSleighError};

use super::RuntimeConstructState;

pub trait RuntimeTemplateExecutor {
    fn emit_op_template(&mut self, state: &RuntimeConstructState, op: &CompiledOpTpl)
        -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{
        CompiledConstructTplKind, CompiledConstructorTemplate, CompiledDisplayTemplate,
        CompiledOpTpl, CompiledTemplateSource,
    };
    use crate::runtime::spine::RuntimeMatchTrace;

    struct NoopExecutor;

    impl RuntimeTemplateExecutor for NoopExecutor {
        fn emit_op_template(
            &mut self,
            _state: &RuntimeConstructState,
            _op: &CompiledOpTpl,
        ) -> Result<()> {
            Ok(())
        }
    }

    fn empty_trace() -> Option<RuntimeMatchTrace> {
        Some(RuntimeMatchTrace {
            root_bucket: "test".into(),
            probes: crate::runtime::spine::RuntimeMatchProbes::default(),
            leaf_constructor_indexes: Default::default(),
            matched_leaf_pattern: None,
        })
    }

    #[test]
    fn spec_derived_empty_template_is_zero_op_success() {
        let state = RuntimeConstructState {
            constructor: crate::runtime::spine::construct::test_constructor_metadata(
                "nop".to_string(),
                CompiledConstructTplKind::Generic,
                std::sync::Arc::new(CompiledConstructorTemplate {
                    handles: Vec::new(),
                    decode_steps: Vec::new(),
                    num_labels: 0,
                    result: None,
                    ops: Vec::new(),
                    template_source: CompiledTemplateSource::SpecDerived,
                }),
                Vec::new(),
                Vec::new(),
                CompiledDisplayTemplate::empty().into(),
                Vec::new().into(),
            ),
            subtable_id: 0,
            constructor_id: 0,
            constructor_slot: 0,
            construct_nodes: Vec::new(),
            handles: Vec::new(),
            exported_handle: None,
            operands: Vec::new(),
            context_register: Default::default(),
            context_known_mask: Default::default(),
            context_commit_values: Vec::new(),
            absolute_offset: 0,
            relative_length: 1,
            length: 1,
            match_trace: empty_trace(),
            replaced_wrapper_patterns: Vec::new(),
        };

        let details = RuntimeTemplateEvaluator::new(&mut NoopExecutor)
            .emit("test-language", &state)
            .expect("SpecDerived empty templates are valid zero-op constructors");
        assert_eq!(
            details.template_source,
            Some(CompiledTemplateSource::SpecDerived)
        );
    }

    #[test]
    fn evaluator_source_has_no_compatibility_emit_hook() {
        let source = include_str!("template.rs");
        assert!(!source.contains(concat!("emit_", "compatibility_op")));
    }
}

pub struct RuntimeTemplateEvaluator<'a, E> {
    emitter: &'a mut E,
}

impl<'a, E> RuntimeTemplateEvaluator<'a, E>
where
    E: RuntimeTemplateExecutor,
{
    pub fn new(emitter: &'a mut E) -> Self {
        Self { emitter }
    }

    pub fn emit(
        &mut self,
        language: &str,
        state: &RuntimeConstructState,
    ) -> Result<RuntimeExecutionDetails> {
        if !state.constructor_template.template_source.is_spec_derived() {
            return Err(RuntimeSleighError::UnsupportedPcodeTemplate {
                language: language.to_string(),
                reason: "non_spec_construct_tpl_not_canonical".to_string(),
            }
            .into());
        }
        if let Some(reason) = state.constructor_template.ghidra_template_shape_error() {
            return Err(RuntimeSleighError::UnsupportedPcodeTemplate {
                language: language.to_string(),
                reason: format!("spec_derived_construct_tpl_contains_{reason}"),
            }
            .into());
        }
        if crate::runtime::diagnostics::sleigh_build_debug_enabled() {
            eprintln!(
                "[template-emit] mnemonic={} template_source={:?} op_count={}",
                state.mnemonic,
                state.constructor_template.template_source,
                state.constructor_template.ops.len()
            );
            for (i, op) in state.constructor_template.ops.iter().enumerate() {
                eprintln!("  [op {}] {:?}", i, op.opcode);
            }
        }
        for op in &state.constructor_template.ops {
            self.emitter.emit_op_template(state, op)?;
        }
        Ok(RuntimeExecutionDetails {
            template_source: Some(state.constructor_template.template_source),
            pending_context_commits: Vec::new(),
            userops: std::sync::Arc::new(std::collections::BTreeMap::new()),
            delay_slot_bytes: 0,
            unimplemented_pcode: (state.constructor_template.template_source
                == CompiledTemplateSource::Unimplemented)
                .then(|| state.mnemonic.to_string()),
        })
    }
}
