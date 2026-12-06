//! Opt-in TTD performance baseline for one fixed guest workload.
//!
//! Run with:
//!
//! ```text
//! cargo test --profile quick-release -p fission-emulator --test integration ttd_performance -- --ignored --nocapture
//! ```
//!
//! This reports recording overhead at several snapshot intervals, estimated
//! retained TTD bytes, seek latency, and reverse-step latency. It is a
//! measurement, not a CI threshold: compare runs on the same machine and
//! workload. The retained-byte estimate includes snapshots, emulator runtime
//! sidecars, and external-input events, but excludes allocator overhead.

use std::path::Path;
use std::time::{Duration, Instant};

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const INSTRUCTIONS: u64 = 4_000;
const SEEK_TARGET: u64 = 3_321;
const REVERSE_STEPS: usize = 16;
const REPETITIONS: usize = 5;
const SNAPSHOT_INTERVALS: [u64; 4] = [0, 1, 64, 256];

fn build(path: &Path, max_inst: u64, interval: u64) -> Emulator {
    let binary = LoadedBinary::from_file(path).expect("load fixture");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("architecture");
    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load ELF image");
    let mut emulator = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(max_inst));
    if interval > 0 {
        emulator = emulator.with_ttd(interval);
    }
    emulator.apply_linux_image(info).expect("apply Linux image");
    emulator
}

fn run_to_end(emulator: &mut Emulator) -> Duration {
    let started = Instant::now();
    emulator.run().expect("run fixed guest workload");
    let elapsed = started.elapsed();
    assert_eq!(emulator.inst_count, INSTRUCTIONS);
    elapsed
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

#[test]
#[ignore = "opt-in performance measurement, not a CI assertion"]
fn ttd_record_seek_and_reverse_step_baseline() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    assert!(fixture.is_file(), "required committed fixture is missing");

    let baseline = median(
        (0..REPETITIONS)
            .map(|_| run_to_end(&mut build(&fixture, INSTRUCTIONS, 0)))
            .collect(),
    );
    eprintln!(
        "baseline: {INSTRUCTIONS} instructions in {:.3}s ({:.2}k inst/s)",
        baseline.as_secs_f64(),
        INSTRUCTIONS as f64 / baseline.as_secs_f64() / 1_000.0,
    );

    for interval in SNAPSHOT_INTERVALS
        .into_iter()
        .filter(|interval| *interval > 0)
    {
        let mut recorded = build(&fixture, INSTRUCTIONS, interval);
        let recording = run_to_end(&mut recorded);
        let recording = median(
            std::iter::once(recording)
                .chain(
                    (1..REPETITIONS)
                        .map(|_| run_to_end(&mut build(&fixture, INSTRUCTIONS, interval))),
                )
                .collect(),
        );
        let stats = recorded.ttd.stats();
        let archive = recorded
            .ttd_trace_archive(fission_emulator::TraceManifest {
                binary_sha256: None,
                architecture: Some("x86-64".to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .expect("export recorded TTD state");
        let runtime_sidecar_bytes: usize = archive
            .backend_states()
            .iter()
            .map(|state| state.payload.len())
            .sum();
        let mut archive_bytes = Vec::new();
        let archive_started = Instant::now();
        archive
            .write_to(&mut archive_bytes)
            .expect("serialize TTD archive");
        let archive_write = archive_started.elapsed();
        eprintln!(
            "record interval={interval}: {:.3}s ({:.2}x baseline), snapshots={}, evicted_snapshots={}, estimated_retained_bytes={}, runtime_sidecar_wire_bytes={}, archive_bytes={}, archive_write_ms={:.3}",
            recording.as_secs_f64(),
            recording.as_secs_f64() / baseline.as_secs_f64(),
            stats.count,
            recorded.ttd.evicted_snapshot_count(),
            stats.memory_bytes,
            runtime_sidecar_bytes,
            archive_bytes.len(),
            archive_write.as_secs_f64() * 1_000.0,
        );

        if interval == 64 {
            let mut seek_samples = Vec::with_capacity(REPETITIONS);
            for _ in 0..REPETITIONS {
                recorded
                    .ttd_seek(INSTRUCTIONS)
                    .expect("reset to end before seek measurement");
                let started = Instant::now();
                recorded
                    .ttd_seek(SEEK_TARGET)
                    .expect("seek to fixed target");
                seek_samples.push(started.elapsed());
                assert_eq!(recorded.inst_count, SEEK_TARGET);
            }
            let seek = median(seek_samples);
            eprintln!(
                "seek interval={interval}, target={SEEK_TARGET}: median {:.3}ms ({REPETITIONS} runs)",
                seek.as_secs_f64() * 1_000.0
            );

            let mut reverse_samples = Vec::with_capacity(REPETITIONS);
            for _ in 0..REPETITIONS {
                recorded
                    .ttd_seek(INSTRUCTIONS)
                    .expect("reset to end before reverse-step measurement");
                let started = Instant::now();
                for _ in 0..REVERSE_STEPS {
                    assert!(recorded.ttd_reverse_step().expect("reverse step"));
                }
                reverse_samples.push(started.elapsed());
            }
            let reverse = median(reverse_samples);
            eprintln!(
                "reverse-step interval={interval}: {} steps median {:.3}ms ({:.3}ms/step, {REPETITIONS} runs)",
                REVERSE_STEPS,
                reverse.as_secs_f64() * 1_000.0,
                reverse.as_secs_f64() * 1_000.0 / REVERSE_STEPS as f64,
            );
        }
    }
}
