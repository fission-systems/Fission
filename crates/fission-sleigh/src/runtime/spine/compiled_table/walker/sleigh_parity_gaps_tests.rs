//! SLEIGH parity gap tests.
use super::*;
use crate::compiler::{compile_x86_64_frontend, discovery};
use std::rc::Rc;

#[test]
fn instruction_probe_observation_is_shared_only_with_its_descendants() {
    let make_estimate = || {
        Rc::new(InstNextShared {
            inst_address: 0x1000,
            inst_buf_start: 0,
            bound_end: Cell::new(2),
            unbound_min: Cell::new(1),
            root_min_length: Cell::new(4),
            observed: Cell::new(false),
        })
    };
    let root = make_estimate();
    let descendant = Rc::clone(&root);
    let other_instruction = make_estimate();
    assert_eq!(root.estimated_rel_len(2, 2), 4);
    assert!(!root.observed.get());
    assert_eq!(descendant.inst_next_addr(2, 2), 0x1004);
    assert!(root.observed.get());
    assert!(!other_instruction.observed.get());
}

/// Independent execution of the original unconditional two-walk algorithm.
/// Compare Debug recursively because the parser state has no PartialEq;
/// this includes handles, context, exports, templates, offsets and traces.
fn assert_probe_reuse_matches_two_walks(
    compiled: &CompiledFrontend,
    bytes: &[u8],
    context_override: Option<crate::runtime::PackedContextOverride>,
) -> bool {
    let mut ctx = CompiledInstructionContext::parse(bytes, 0x1000).unwrap();
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    if let Some(bits) = context_override {
        bits.apply_to(&mut ctx.context_register, &mut ctx.context_known_mask);
    }
    let selection = select_constructor(compiled, "instruction", &ctx)
        .unwrap()
        .expect("selected instruction");
    let strategy = RuntimeDecodeStrategy::for_table();
    let mut pool = DecodePool::default();
    let estimate = InstNextShared::for_root(&ctx, selection.constructor);
    let probe = CompiledParserWalker::new(
        compiled,
        strategy,
        &ctx,
        selection.clone(),
        &estimate,
        true,
        0,
        BindMode::Full,
        &mut pool,
    )
    .unwrap()
    .walk()
    .expect("original probe");
    let observed = estimate.observed.get();
    let full_len = probe
        .relative_length
        .max(probe.length.saturating_sub(ctx.cursor));
    let shared = InstNextShared {
        inst_address: ctx.address,
        inst_buf_start: ctx.cursor,
        bound_end: Cell::new(ctx.cursor),
        unbound_min: Cell::new(0),
        root_min_length: Cell::new(full_len),
        observed: Cell::new(false),
    };
    let expected = CompiledParserWalker::new(
        compiled,
        strategy,
        &ctx,
        selection.clone(),
        &shared,
        false,
        0,
        BindMode::Full,
        &mut pool,
    )
    .unwrap()
    .walk()
    .expect("original second walk");
    let actual = bind_instruction(compiled, strategy, &ctx, selection).expect("optimized bind");
    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
    if !observed {
        assert_eq!(format!("{probe:?}"), format!("{expected:?}"));
    }
    observed
}

#[test]
fn instruction_probe_reuse_preserves_x86_states_and_relative_fallback() {
    let compiled = compile_x86_64_frontend().unwrap();
    for bytes in [
        &[0x57][..],                                     // register operand
        &[0x48, 0x89, 0x5c, 0x24, 0x08][..],             // prefix + SIB memory
        &[0x48, 0xb8, 0x34, 0x12, 0, 0, 0, 0, 0, 0][..], // wide immediate
    ] {
        assert!(!assert_probe_reuse_matches_two_walks(
            &compiled, bytes, None
        ));
    }
    for bytes in [
        &[0xe8, 0x10, 0, 0, 0][..],
        &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0][..],
        &[0xc7, 0x05, 0x10, 0, 0, 0, 0x34, 0x12, 0, 0][..],
        &[0x83, 0x3d, 0x10, 0, 0, 0, 1][..],
    ] {
        assert!(assert_probe_reuse_matches_two_walks(&compiled, bytes, None));
    }
}

#[test]
fn instruction_probe_reuse_preserves_aarch64_and_thumb_states() {
    let aarch64 = crate::compiler::compile_frontend_for_entry_spec(
        &crate::compiler::spec_root_for_arch("AARCH64").join("AARCH64.slaspec"),
    )
    .unwrap();
    for bytes in [
        &[0xc0, 0x03, 0x5f, 0xd6][..], // ret
        &[0x00, 0x04, 0x00, 0x91][..], // add x0,x0,#1
        &[0xfd, 0x7b, 0xbf, 0xa9][..], // stp pre-index
        &[0x04, 0, 0, 0x94][..],       // bl
    ] {
        assert_probe_reuse_matches_two_walks(&aarch64, bytes, None);
    }
    let thumb = crate::compiler::compile_frontend_for_entry_spec(
        &crate::compiler::spec_root_for_arch("ARM").join("ARM8m_le.slaspec"),
    )
    .unwrap();
    for bytes in [&[0xff, 0xf7, 0xf4, 0xfe][..], &[0x70, 0x47][..]] {
        assert_probe_reuse_matches_two_walks(&thumb, bytes, None);
    }
    // The bind state contains deferred context commits as well as handles.
    assert_probe_reuse_matches_two_walks(
        &thumb,
        &[0x88, 0xbf],
        Some(crate::runtime::PackedContextOverride::from_words(
            thumb.default_context,
            thumb.default_context_known_mask,
        )),
    );
}

#[test]
fn test_decode_pool_reuses_allocations() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");

    let initial_pool_len = DECODE_POOL.with(|p| p.borrow().len());

    let _decoded =
        crate::runtime::spine::compiled_table::decode_instruction(&compiled, &[0x57], 0x1000)
            .expect("decode push rdi");

    let post_pool_len = DECODE_POOL.with(|p| p.borrow().len());
    assert!(
        post_pool_len > initial_pool_len,
        "Pool should have received the dropped walker vectors"
    );

    let pool_item = DECODE_POOL.with(|p| p.borrow_mut().pop()).unwrap();
    assert!(pool_item.walk_stack.is_empty());
    assert!(
        pool_item.frames[0].handles.capacity() > 0,
        "Capacity of handles vector should be preserved"
    );
}

/// One bind takes one scratch pool from the thread and hands it down to
/// every nested walk, each depth reusing its own buffers. Taking and
/// returning a pool per walk was thread-local traffic on every
/// constructor of every decode.
#[test]
fn a_bind_takes_one_pool_for_all_its_nested_walks() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
    DECODE_POOL.with(|pool| pool.borrow_mut().clear());
    // mov rax, [rbx + rcx*4 + 0x10]: instruction -> operand tables -> address tables
    crate::runtime::spine::compiled_table::decode_instruction(
        &compiled,
        &[0x48, 0x8b, 0x44, 0x8b, 0x10],
        0x1000,
    )
    .expect("decode mov");
    let pools = DECODE_POOL.with(|pool| std::mem::take(&mut *pool.borrow_mut()));
    assert_eq!(pools.len(), 1, "one pool per bind");
    assert!(
        pools[0].frames.len() > 2,
        "nested walks reuse per-depth buffers"
    );
    assert!(pools[0].walk_stack.is_empty());
}

/// A bind that fails below the root names the path to the failure: the
/// enclosing constructors, operands and tables, outermost first.
#[test]
fn a_nested_bind_failure_names_its_parser_path() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
    // `inc dword ptr [rip + disp32]` with the displacement missing: reaches
    // `subtable(m32)` -> `subtable(Mem)` -> `addr64` and fails inside `addr64`.
    let bytes = [0xff, 0x05];
    let error =
        crate::runtime::spine::compiled_table::decode_instruction(&compiled, &bytes, 0x40103d)
            .expect_err("addr64 has no match for these bytes");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("sleigh parser path: constructor(sla:instruction:"),
        "{text}"
    );
    assert!(
        text.contains("::inc) -> operand(2) -> subtable(m32) -> constructor(sla:m32:"),
        "{text}"
    );
    assert!(
        text.contains("::dword ptr) -> operand(0) -> subtable(Mem)"),
        "{text}"
    );
    assert!(text.contains("-> subtable(addr64)"), "{text}");
    assert!(
        text.ends_with("-> subtable(pcRelSimm32): tokenfield byte 3 out of range"),
        "{text}"
    );
}

#[test]
fn test_walk_stack_backtrace_on_failure() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");

    let result =
        crate::runtime::spine::compiled_table::decode_instruction(&compiled, &[0x48, 0x89], 0x1000);

    if let Err(err) = result {
        let err_str = format!("{err:?}");
        assert!(
            err_str.contains("sleigh parser path:") || err_str.contains("constructor("),
            "Error should contain sleigh parser path backtrace: {err_str}"
        );
    }
}
