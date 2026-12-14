//! `decode_window_chunked` must return exactly what the sequential sweep does,
//! whatever the seams fall on.

use super::*;

/// Deterministic byte stream; no rand dependency.
fn xorshift(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Valid x86-64 of mixed lengths (1-7 bytes) with a few long forms, so a nominal
/// seam usually lands inside an instruction.
fn x86_stream(repeats: usize) -> Vec<u8> {
    let pieces: [&[u8]; 9] = [
        &[0x55],
        &[0x48, 0x89, 0xe5],
        &[0x48, 0x83, 0xec, 0x10],
        &[0x89, 0x7d, 0xfc],
        &[0xe8, 0x10, 0x00, 0x00, 0x00],
        &[0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0x48, 0x8d, 0x05, 0x34, 0x12, 0x00, 0x00],
        &[0xb8, 0x01, 0x00, 0x00, 0x00],
        &[0xc3],
    ];
    let mut out = Vec::new();
    for i in 0..repeats {
        out.extend_from_slice(pieces[i % pieces.len()]);
        out.extend_from_slice(pieces[(i * 7 + 3) % pieces.len()]);
    }
    out
}

fn assert_same(
    frontend: &RuntimeSleighFrontend,
    bytes: &[u8],
    base: u64,
    chunk_len: usize,
    threads: usize,
) {
    let sequential = frontend.decode_window(bytes, base, usize::MAX);
    let chunked = frontend.decode_window_chunked(bytes, base, chunk_len, threads, None);
    match (sequential, chunked) {
        (Ok(a), Ok(b)) => assert!(
            a == b,
            "chunk_len {chunk_len} threads {threads}: {} vs {} instructions, first difference at {:?}",
            a.len(),
            b.len(),
            a.iter().zip(&b).position(|(x, y)| x != y)
        ),
        (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "chunk_len {chunk_len}"),
        (a, b) => panic!(
            "chunk_len {chunk_len}: sequential ok={} chunked ok={}",
            a.is_ok(),
            b.is_ok()
        ),
    }
}

#[test]
fn chunked_decode_equals_sequential_on_valid_x86_code() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    let bytes = x86_stream(6000);
    let decoded = frontend
        .decode_window(&bytes, 0x40_0000, usize::MAX)
        .unwrap();
    assert!(decoded.len() > 10_000, "stream must span many seams");
    for chunk_len in [1000, 1001, 4093, 4096, 7777, 20_000] {
        for threads in [2, 4] {
            assert_same(&frontend, &bytes, 0x40_0000, chunk_len, threads);
        }
    }
}

#[test]
fn chunked_decode_equals_sequential_when_the_sweep_stops_midway() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    let mut bytes = x86_stream(4000);
    // 0x06 is not an instruction in 64-bit mode: the sweep ends there, and a
    // speculative piece starting later still decodes happily past it.
    for at in [bytes.len() / 3, bytes.len() / 2] {
        let mut stopped = bytes.clone();
        stopped[at] = 0x06;
        stopped[at + 1] = 0x06;
        for chunk_len in [999, 4096, 10_007] {
            assert_same(&frontend, &stopped, 0x1000, chunk_len, 3);
        }
    }
    // A truncated final instruction, and data that never decodes at all.
    bytes.push(0xe8);
    assert_same(&frontend, &bytes, 0x1000, 4096, 4);
    assert_same(&frontend, &[0x06; 5000], 0x1000, 1024, 4);
}

#[test]
fn chunked_decode_equals_sequential_on_arbitrary_bytes() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    for seed in 1..=8u64 {
        let bytes = xorshift(seed, 120_000);
        for chunk_len in [511, 4096, 30_000] {
            assert_same(&frontend, &bytes, 0x7000_0000, chunk_len, 4);
        }
    }
}

/// ARM queues context commits (`globalset`), so seams must not carry state the
/// speculative piece never saw.
#[test]
fn chunked_decode_equals_sequential_where_context_commits_exist() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").unwrap();
    for seed in 1..=6u64 {
        let bytes = xorshift(seed * 977, 80_000);
        for chunk_len in [1000, 4097, 20_000] {
            assert_same(&frontend, &bytes, 0x1_0000, chunk_len, 4);
        }
    }
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8m_le").unwrap();
    for seed in 1..=6u64 {
        let bytes = xorshift(seed * 31, 80_000);
        for chunk_len in [1000, 4097, 20_000] {
            assert_same(&frontend, &bytes, 0x800_0000, chunk_len, 4);
        }
    }
}

#[test]
fn chunked_decode_degrades_to_the_sequential_sweep() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    let bytes = x86_stream(500);
    // One thread, one chunk, empty input, and an address window that would
    // overflow all take the plain path.
    assert_same(&frontend, &bytes, 0x1000, 100, 1);
    assert_same(&frontend, &bytes, 0x1000, bytes.len() + 1, 4);
    assert_same(&frontend, &[], 0x1000, 100, 4);
    assert_same(&frontend, &bytes, u64::MAX - 10, 100, 4);
}

/// Valid code with short random islands, cut into pieces much smaller than the
/// islands' spacing, so speculative pieces start misaligned, fail, resume, and
/// the real stream has to find them again.
#[test]
fn chunked_decode_equals_sequential_with_data_islands_and_tiny_pieces() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    for seed in 1..=12u64 {
        let mut bytes = x86_stream(900);
        let noise = xorshift(seed * 7919, 4096);
        // Overwrite a few islands with noise; keep most of the stream valid.
        for island in 0..4usize {
            let at = (island + 1) * bytes.len() / 6;
            let len = 1 + (noise[island] as usize % 24);
            for i in 0..len.min(bytes.len() - at) {
                bytes[at + i] = noise[100 + island * 31 + i];
            }
        }
        for chunk_len in [17, 64, 131, 300, 1024] {
            for threads in [2, 5] {
                assert_same(&frontend, &bytes, 0x40_1000, chunk_len, threads);
            }
        }
    }
}

fn assert_same_resyncing(
    frontend: &RuntimeSleighFrontend,
    bytes: &[u8],
    base: u64,
    chunk_len: usize,
    threads: usize,
) {
    let sequential = frontend.decode_window_resyncing_sequential(bytes, base);
    let chunked = frontend.decode_window_resyncing_chunked(bytes, base, chunk_len, threads);
    match (sequential, chunked) {
        (Ok(a), Ok(b)) => {
            assert!(
                a.instructions == b.instructions,
                "chunk_len {chunk_len} threads {threads}: {} vs {} instructions, first difference at {:?}",
                a.instructions.len(),
                b.instructions.len(),
                a.instructions
                    .iter()
                    .zip(&b.instructions)
                    .position(|(x, y)| x != y)
            );
            assert_eq!(
                a.undecoded, b.undecoded,
                "chunk_len {chunk_len} threads {threads}"
            );
        }
        (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "chunk_len {chunk_len}"),
        (a, b) => panic!(
            "chunk_len {chunk_len}: sequential ok={} chunked ok={}",
            a.is_ok(),
            b.is_ok()
        ),
    }
}

/// Every byte of the window is either inside a returned instruction or inside
/// exactly one undecoded range, and the two never overlap.
fn assert_partition(sweep: &ResyncSweep, base: u64, len: usize) {
    let mut spans: Vec<(u64, u64)> = sweep
        .instructions
        .iter()
        .map(|i| (i.address, i.address + i.length as u64))
        .chain(
            sweep
                .undecoded
                .iter()
                .map(|r| (r.address, r.address + r.length)),
        )
        .collect();
    spans.sort_unstable();
    let mut at = base;
    for (start, end) in spans {
        assert_eq!(start, at, "hole or overlap at 0x{at:x}");
        assert!(end > start);
        at = end;
    }
    // A last step may probe past the end; the range is clamped to the window.
    assert_eq!(at, base + len as u64, "window not covered");
}

fn arm_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// An A32 literal-pool word between two functions (the real case: NETGEAR
/// RAX50 `upnpd`, where `0x0004e2b8` after the first function matches no ARM
/// constructor). The plain sweep ends there; the resyncing sweep records the
/// word and decodes the next function, call included.
#[test]
fn resyncing_sweep_continues_past_an_undecodable_literal_pool_word() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").unwrap();
    let base = 0x93a0 - 12;
    let bytes = arm_words(&[
        0xe92d_4010, // push {r4, lr}
        0xe3a0_0000, // mov r0, #0
        0xe8bd_8010, // pop {r4, pc}
        0x0004_e2b8, // literal pool word
        0xe92d_4010, // push {r4, lr}
        0xebff_fffe, // bl <self>
        0xe8bd_8010, // pop {r4, pc}
    ]);

    let plain = frontend.decode_window(&bytes, base, usize::MAX).unwrap();
    assert_eq!(plain.len(), 3, "the plain sweep stops at the pool word");

    let sweep = frontend
        .decode_window_resyncing(&bytes, base, None, None)
        .unwrap();
    let addresses: Vec<u64> = sweep.instructions.iter().map(|i| i.address).collect();
    assert_eq!(
        addresses,
        vec![base, base + 4, base + 8, base + 16, base + 20, base + 24]
    );
    assert_eq!(
        sweep.undecoded,
        vec![UndecodedRange {
            address: 0x93a0,
            length: 4
        }]
    );
    let call = &sweep.instructions[4];
    assert_eq!(call.flow_kind, DecodedFlowKind::Call);
    assert_eq!(call.direct_target, Some(base + 20));
    assert_partition(&sweep, base, bytes.len());
}

/// A32 code steps by its 4-byte grain, not the language's 2-byte alignment
/// (which exists for Thumb): a probe half-way into a word would decode bytes
/// of two different words as one instruction.
#[test]
fn resyncing_sweep_keeps_the_streams_own_grain() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").unwrap();
    assert_eq!(frontend.instruction_alignment(), 2);
    let base = 0x1_0000;
    let mut words = vec![0xe3a0_0000; 8];
    words.extend([0x0004_e2b8; 3]);
    words.extend([0xe12f_ff1e; 4]); // bx lr
    let bytes = arm_words(&words);
    let sweep = frontend
        .decode_window_resyncing(&bytes, base, None, None)
        .unwrap();
    assert!(
        sweep.instructions.iter().all(|i| i.address % 4 == 0),
        "no probe off the 4-byte lattice"
    );
    assert_eq!(sweep.instructions.len(), 12);
    assert_eq!(
        sweep.undecoded,
        vec![UndecodedRange {
            address: base + 32,
            length: 12
        }]
    );
}

/// A window that decodes end to end gives what the plain sweep gives and no
/// gaps; a truncated final instruction is reported as a gap.
#[test]
fn resyncing_sweep_matches_the_plain_sweep_on_clean_code() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    let mut bytes = x86_stream(2000);
    let plain = frontend
        .decode_window(&bytes, 0x40_0000, usize::MAX)
        .unwrap();
    let sweep = frontend
        .decode_window_resyncing(&bytes, 0x40_0000, None, None)
        .unwrap();
    assert_eq!(sweep.instructions, plain);
    assert!(sweep.undecoded.is_empty());

    bytes.push(0xe8);
    assert_eq!(
        frontend
            .decode_window(&bytes, 0x40_0000, usize::MAX)
            .unwrap(),
        plain
    );
    let sweep = frontend
        .decode_window_resyncing(&bytes, 0x40_0000, None, None)
        .unwrap();
    assert_eq!(sweep.instructions, plain);
    assert_eq!(
        sweep.undecoded,
        vec![UndecodedRange {
            address: 0x40_0000 + bytes.len() as u64 - 1,
            length: 1
        }]
    );
}

#[test]
fn chunked_resyncing_sweep_equals_sequential_with_data_islands() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    for seed in 1..=12u64 {
        let mut bytes = x86_stream(900);
        let noise = xorshift(seed * 7919, 4096);
        for island in 0..4usize {
            let at = (island + 1) * bytes.len() / 6;
            let len = 1 + (noise[island] as usize % 24);
            for i in 0..len.min(bytes.len() - at) {
                bytes[at + i] = noise[100 + island * 31 + i];
            }
        }
        // 0x06 never decodes in 64-bit mode: a gap the sweep must cross.
        let at = bytes.len() / 2;
        bytes[at..at + 3].fill(0x06);
        let sweep = frontend
            .decode_window_resyncing_sequential(&bytes, 0x40_1000)
            .unwrap();
        assert!(!sweep.undecoded.is_empty());
        assert_partition(&sweep, 0x40_1000, bytes.len());
        for chunk_len in [17, 64, 131, 300, 1024] {
            for threads in [2, 5] {
                assert_same_resyncing(&frontend, &bytes, 0x40_1000, chunk_len, threads);
            }
        }
    }
}

#[test]
fn chunked_resyncing_sweep_equals_sequential_on_arbitrary_bytes() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    for seed in 1..=4u64 {
        let bytes = xorshift(seed, 60_000);
        for chunk_len in [511, 4096, 30_000] {
            assert_same_resyncing(&frontend, &bytes, 0x7000_0000, chunk_len, 4);
        }
    }
    assert_same_resyncing(&frontend, &[0x06; 5000], 0x1000, 1024, 4);
    assert_same_resyncing(&frontend, &[], 0x1000, 100, 4);
    for language in ["ARM8_le", "ARM8m_le"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
        for seed in 1..=3u64 {
            let bytes = xorshift(seed * 977, 40_000);
            let sweep = frontend
                .decode_window_resyncing_sequential(&bytes, 0x1_0000)
                .unwrap();
            assert_partition(&sweep, 0x1_0000, bytes.len());
            for chunk_len in [1000, 4097] {
                assert_same_resyncing(&frontend, &bytes, 0x1_0000, chunk_len, 4);
            }
        }
    }
}

/// 65816 `SEP #$30` sets `ctx_MF`/`ctx_XF`, which the `.sla` marks `flow`:
/// every later instruction on the linear stream decodes with 8-bit
/// immediates. The flowing context is state the stream carries across a
/// seam, like a queued commit, so a chunked sweep must hand it to the next
/// piece rather than restart that piece with the default context.
#[test]
fn chunked_decode_carries_flowing_context_across_a_seam() {
    let entry = crate::compiler::discover_all_entry_specs()
        .expect("discover entry specs")
        .into_iter()
        .find(|e| e.language_ids.iter().any(|id| id == "65816:LE:16:default"))
        .expect("65816 entry spec");
    let compiled =
        crate::compiler::compile_frontend_for_entry_spec(&entry.path).expect("compile 65816");
    let frontend = RuntimeSleighFrontend {
        language: "65816:LE:16:default".to_string(),
        entry,
        status: RuntimeFrontendStatus::ExecutableCandidate,
        engine: Some(ExecutionEngineKey::CompiledTable),
        compiled: Some(std::sync::Arc::new(compiled)),
    };
    let lda8 = [0xa9, 0x20]; // LDA #$20 with an 8-bit accumulator
                             // Control: without SEP the same bytes are 3-byte LDAs, so a piece that
                             // lost the flowing context decodes differently.
    let plain = frontend
        .decode_window(&[0xa9, 0x20, 0xa9, 0x20], 0x1000, 1)
        .unwrap();
    assert_eq!(plain[0].length, 3, "default ctx_MF is a 16-bit immediate");

    for nops in [0usize, 700] {
        // `nops` NOPs (no commits) put SEP in a later piece; 0 puts it in
        // the first. Either way the LDAs run on past several seams.
        let mut bytes = vec![0xea; nops];
        bytes.extend_from_slice(&[0xe2, 0x30]);
        for _ in 0..1500 {
            bytes.extend_from_slice(&lda8);
        }
        let sequential = frontend.decode_window(&bytes, 0x1000, usize::MAX).unwrap();
        assert!(
            sequential[nops + 1..].iter().all(|i| i.length == 2),
            "sequential: every LDA after SEP #$30 is 2 bytes"
        );
        for chunk_len in [257, 1000] {
            for threads in [2, 4] {
                assert_same(&frontend, &bytes, 0x1000, chunk_len, threads);
                assert_same_resyncing(&frontend, &bytes, 0x1000, chunk_len, threads);
            }
        }
    }
}
