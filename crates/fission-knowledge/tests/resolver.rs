use std::path::Path;

use fission_kb::resolver::FunctionFingerprint;
use fission_knowledge::{FKB_GENERATION_ENV, FissionKnowledge, c_consumer_context};

#[test]
fn recovers_real_zlib_function_and_types_when_generation_configured() {
    let Ok(generation) = std::env::var(FKB_GENERATION_ENV) else {
        // Optional resource: the integration check runs when a generation is provided.
        return;
    };
    let knowledge = FissionKnowledge::open(Path::new(&generation)).unwrap();
    let context = c_consumer_context();
    let fingerprint = FunctionFingerprint {
        code_sha256: Some(
            "10835aeb5142a6adaffaff80d3a3464a40097c0c7971708564f72d690f094bc7".to_owned(),
        ),
        normalized_code_sha256: Some(
            "10835aeb5142a6adaffaff80d3a3464a40097c0c7971708564f72d690f094bc7".to_owned(),
        ),
        size: Some(330),
        symbol: None,
    };
    let matches = knowledge.identify_function(&fingerprint, &context).unwrap();
    let matched = matches
        .iter()
        .find(|candidate| {
            candidate.dataset_id.ends_with("/O2")
                && candidate.symbol_name.as_deref() == Some("_tr_align")
        })
        .expect("zlib _tr_align identified");
    assert_eq!(matched.trust.verification, "tested");
    assert_eq!(matched.trust.consumer_policy, "strong_hint");
    assert!(matched.is_analysis_usable());

    let resolution = knowledge
        .resolve_type("z_stream_s", &context)
        .unwrap()
        .expect("z_stream_s resolves");
    assert_eq!(resolution.kind, "struct");
    assert!(resolution.layouts.iter().any(|layout| {
        layout.dataset_id.ends_with("/O2")
            && layout.size == Some(112)
            && layout.is_analysis_usable()
    }));

    let proto = knowledge
        .resolve_prototype("adler32", &context)
        .unwrap()
        .expect("adler32 resolves");
    assert!(
        proto
            .layouts
            .iter()
            .any(|layout| layout.dataset_id.ends_with("/O2") && layout.is_analysis_usable())
    );
}
