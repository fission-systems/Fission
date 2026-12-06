use super::*;

#[test]
fn native_worker_request_carries_float_register_liveness() {
    let binary = LoadedBinary::from_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/testdata/win_x64_exit.exe"),
    )
    .expect("load PE64 metadata");
    let options = nir_options_with_recovery(&binary, false, false);
    let float_offset = options
        .cspec_float_return_offset
        .expect("resolve float slot");
    let language = "x86:LE:64:default";
    let frontend = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_language(language)
        .expect("load x86-64 SLEIGH");
    // movd xmm0, eax; ret
    let entry = 0x1000;
    let pcode = frontend
        .lift_raw_pcode_function(&[0x66, 0x0f, 0x6e, 0xc0, 0xc3], entry)
        .expect("lift return");
    let writes_float = |func: &PcodeFunction| {
        func.blocks.iter().flat_map(|block| &block.ops).any(|op| {
            op.output
                .as_ref()
                .is_some_and(|out| out.offset == float_offset)
        })
    };
    assert!(
        writes_float(&pcode),
        "fixture must write the float return slot"
    );
    let request = make_nir_request(
        &serde_json::to_string(&pcode).unwrap(),
        entry,
        "float_result",
        options,
        NirTypeContext::default(),
    );
    let request: NirWorkerRequest = serde_json::from_str(&serde_json::to_string(&request).unwrap())
        .expect("worker request round trip");
    assert!(request.options.cspec_float_return_offset.is_none());
    let mut pcode = parse_nir_worker_pcode(&request.pcode_json).unwrap();
    let mut without_ranges = pcode.clone();
    let mut fallback_options = request.options.clone();
    fallback_options.cspec_return_live_outs = None;
    optimizer_for_request(
        &pcode,
        Some(language),
        &fallback_options,
        &production_intrinsic_capabilities(),
    )
    .optimize(&mut without_ranges);
    // The optimizer now treats every register write as caller-visible, so
    // the write survives without the transported slots too (before, this
    // control exhibited the loss). For register storage the slots are
    // redundant with that rule; this test still checks they arrive.
    assert!(
        writes_float(&without_ranges),
        "a register write must survive without transported return slots"
    );
    optimizer_for_request(
        &pcode,
        Some(language),
        &request.options,
        &production_intrinsic_capabilities(),
    )
    .optimize(&mut pcode);
    assert!(
        writes_float(&pcode),
        "optimizer dropped the float return slot"
    );
}
