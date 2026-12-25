//! Function discovery's outcome, kept between processes.
//!
//! Discovery decodes every executable byte of the program to find function
//! starts, on every command that needs the function list. What it leaves
//! behind is small: the function list, whether it is sorted, the starts that
//! run in the low-bit code mode, and a report. That outcome is stored under
//! the digest of the program as it was before discovery and replayed onto a
//! program with the same digest.
//!
//! An outcome is stored only after replaying it on a copy of the program as
//! it was reproduced, digest for digest, the program discovery left. If
//! discovery ever changes a table this module does not replay, nothing is
//! stored and every run discovers again: the gap costs time, never a wrong
//! function list.

use std::sync::Arc;

use fission_core::analysis_cache::{Decoder, Digest, Encoder, Store};
use fission_loader::{FunctionInfo, LoadedBinary};

use super::types::FunctionDiscoveryReport;
use crate::analysis::persisted::{decode_addresses, encode_addresses, slot_in};

/// Namespace and payload layout of the stored outcome.
const PERSISTED: (&str, u32) = ("function-discovery", 2);

/// Everything discovery changed and reported.
#[derive(Debug, Clone)]
struct DiscoveryOutcome {
    functions: Vec<FunctionInfo>,
    functions_sorted: bool,
    low_bit_mode_starts: Vec<u64>,
    report: FunctionDiscoveryReport,
    /// Digest of the program after discovery.
    state_after: Digest,
}

// `FunctionInfo` has no `PartialEq`; compare what the codec carries.
impl PartialEq for FunctionRow<'_> {
    fn eq(&self, other: &Self) -> bool {
        let mut a = Encoder::new();
        let mut b = Encoder::new();
        encode_function(&mut a, self.0);
        encode_function(&mut b, other.0);
        a.finish() == b.finish()
    }
}

struct FunctionRow<'a>(&'a FunctionInfo);

fn encode_function(out: &mut Encoder, info: &FunctionInfo) {
    let FunctionInfo {
        name,
        address,
        size,
        is_export,
        is_import,
        origin,
        kind,
        source_section,
        external_library,
        is_thunk_like,
        thunk_target,
    } = info;
    out.str(name)
        .u64(*address)
        .u64(*size)
        .bool(*is_export)
        .bool(*is_import)
        .opt_str(origin.as_deref())
        .opt_str(kind.as_deref())
        .opt_str(source_section.as_deref())
        .opt_str(external_library.as_deref())
        .bool(*is_thunk_like)
        .opt_u64(*thunk_target);
}

fn decode_function(input: &mut Decoder<'_>) -> Option<FunctionInfo> {
    Some(FunctionInfo {
        name: input.str()?.to_owned(),
        address: input.u64()?,
        size: input.u64()?,
        is_export: input.bool()?,
        is_import: input.bool()?,
        origin: input.opt_str()?.map(str::to_owned),
        kind: input.opt_str()?.map(str::to_owned),
        source_section: input.opt_str()?.map(str::to_owned),
        external_library: input.opt_str()?.map(str::to_owned),
        is_thunk_like: input.bool()?,
        thunk_target: input.opt_u64()?,
    })
}

/// Bytes of the shortest encoded function: an empty name's length, two
/// integers, three flags and five absent options.
const MIN_FUNCTION_LEN: usize = 8 + 8 + 8 + 3 + 5;

impl DiscoveryOutcome {
    fn of(binary: &LoadedBinary, report: &FunctionDiscoveryReport) -> Self {
        Self {
            functions: binary.functions.clone(),
            functions_sorted: binary.functions_sorted,
            low_bit_mode_starts: binary.low_bit_mode_starts.clone(),
            report: report.clone(),
            state_after: binary.state_fingerprint(),
        }
    }

    /// Put the program in the state discovery left it in.
    fn apply(&self, binary: &mut LoadedBinary) {
        let inner = binary.inner_mut();
        inner.functions.clone_from(&self.functions);
        inner.functions_sorted = self.functions_sorted;
        inner
            .low_bit_mode_starts
            .clone_from(&self.low_bit_mode_starts);
        binary.rebuild_function_indices();
    }

    fn encode(&self, out: &mut Encoder) {
        let Self {
            functions,
            functions_sorted,
            low_bit_mode_starts,
            report,
            state_after,
        } = self;
        out.usize(functions.len());
        for function in functions {
            encode_function(out, function);
        }
        out.bool(*functions_sorted);
        encode_addresses(out, low_bit_mode_starts.iter());
        let FunctionDiscoveryReport {
            decoded_instruction_count,
            decode_count,
            call_target_count,
            jump_target_count,
            accepted_function_count,
            unsupported_runtime,
            extent_closed_count,
            extent_open_count,
        } = report;
        out.usize(*decoded_instruction_count)
            .usize(*decode_count)
            .usize(*call_target_count)
            .usize(*jump_target_count)
            .usize(*accepted_function_count)
            .bool(*unsupported_runtime)
            .usize(*extent_closed_count)
            .usize(*extent_open_count);
        out.digest(state_after);
    }

    fn decode(input: &mut Decoder<'_>) -> Option<Self> {
        let count = input.count(MIN_FUNCTION_LEN)?;
        let mut functions = Vec::with_capacity(count);
        for _ in 0..count {
            functions.push(decode_function(input)?);
        }
        Some(Self {
            functions,
            functions_sorted: input.bool()?,
            low_bit_mode_starts: decode_addresses(input)?,
            report: FunctionDiscoveryReport {
                decoded_instruction_count: input.usize()?,
                decode_count: input.usize()?,
                call_target_count: input.usize()?,
                jump_target_count: input.usize()?,
                accepted_function_count: input.usize()?,
                unsupported_runtime: input.bool()?,
                extent_closed_count: input.usize()?,
                extent_open_count: input.usize()?,
            },
            state_after: input.digest()?,
        })
    }
}

impl PartialEq for FunctionInfoList<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(other.0)
                .all(|(a, b)| FunctionRow(a) == FunctionRow(b))
    }
}

struct FunctionInfoList<'a>(&'a [FunctionInfo]);

/// Run discovery on `binary`, or replay the outcome `store` holds for this
/// exact program. `discover` is the discovery itself.
pub(super) fn discover_or_replay(
    store: Option<Arc<Store>>,
    binary: &mut LoadedBinary,
    discover: impl FnOnce(&mut LoadedBinary) -> FunctionDiscoveryReport,
) -> FunctionDiscoveryReport {
    let Some(entry) = store.and_then(|store| slot_in(store, binary, PERSISTED.0, PERSISTED.1))
    else {
        return discover(binary);
    };
    if let Some(outcome) = entry.load(DiscoveryOutcome::decode) {
        outcome.apply(binary);
        // The outcome was stored with the digest of the program it leaves.
        binary.adopt_state_fingerprint(outcome.state_after);
        return outcome.report;
    }

    let before = binary.clone();
    let report = discover(binary);
    let outcome = DiscoveryOutcome::of(binary, &report);
    // The next process adopts `state_after` as the digest of the program it
    // replays into, so what is stored is what was shown to leave exactly
    // that program: the outcome as it reads back from its own encoding,
    // replayed onto the program discovery started from.
    let mut payload = Encoder::new();
    outcome.encode(&mut payload);
    let payload = payload.finish();
    let mut input = Decoder::new(&payload);
    let read_back = DiscoveryOutcome::decode(&mut input).filter(|_| input.finish().is_some());
    if let Some(read_back) = read_back {
        let mut replayed = before;
        read_back.apply(&mut replayed);
        if replayed.state_fingerprint() == outcome.state_after {
            entry.store_encoded(&payload);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::persisted::test_support::temp_store;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    /// The program before discovery. Its function list is not marked sorted,
    /// so that marking it is one of the things discovery leaves behind.
    fn program() -> LoadedBinary {
        let mut binary =
            LoadedBinaryBuilder::new("discovery.bin".into(), DataBuffer::Heap(vec![0xC3; 64]))
                .format("ELF")
                .arch_spec("x86:LE:64:default")
                .is_64bit(true)
                .image_base(0x1000)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: 0x1000,
                    virtual_size: 64,
                    file_offset: 0,
                    file_size: 64,
                    is_executable: true,
                    is_readable: true,
                    is_writable: false,
                })
                .add_function(FunctionInfo {
                    name: "known".into(),
                    address: 0x1000,
                    size: 1,
                    ..Default::default()
                })
                .build()
                .expect("fixture");
        binary.inner_mut().functions_sorted = false;
        binary
    }

    /// A stand-in for discovery: adds one function, marks one start, and
    /// counts how often it ran.
    fn fake_discovery(
        runs: &std::cell::Cell<u32>,
    ) -> impl Fn(&mut LoadedBinary) -> FunctionDiscoveryReport + '_ {
        move |binary| {
            runs.set(runs.get() + 1);
            binary.functions.push(FunctionInfo {
                name: "found".into(),
                address: 0x1010,
                size: 0,
                origin: Some(FunctionInfo::SCAN_INFERRED_ORIGIN.into()),
                thunk_target: Some(0x1020),
                ..Default::default()
            });
            binary.functions.sort_by_key(|function| function.address);
            binary.functions_sorted = true;
            binary.rebuild_function_indices();
            binary.mark_low_bit_mode_start(0x1010);
            FunctionDiscoveryReport {
                decoded_instruction_count: 64,
                decode_count: 70,
                call_target_count: 2,
                jump_target_count: 3,
                accepted_function_count: 1,
                unsupported_runtime: false,
                extent_closed_count: 4,
                extent_open_count: 5,
            }
        }
    }

    #[test]
    fn a_second_process_replays_the_outcome_instead_of_discovering() {
        let (_dir, store) = temp_store();
        let runs = std::cell::Cell::new(0);

        let mut first = program();
        let first_report =
            discover_or_replay(Some(store.clone()), &mut first, fake_discovery(&runs));
        assert_eq!(runs.get(), 1);
        assert_eq!(store.counters().stores, 1);

        // A fresh load of the same file, as another process would hold it.
        let mut second = program();
        let second_report =
            discover_or_replay(Some(store.clone()), &mut second, fake_discovery(&runs));
        assert_eq!(runs.get(), 1, "the stored outcome was replayed");
        assert_eq!(second_report, first_report);
        assert_eq!(second.state_fingerprint(), first.state_fingerprint());
        assert!(FunctionInfoList(&second.functions) == FunctionInfoList(&first.functions));
        assert_eq!(
            second.function_at_exact(0x1010).map(|f| f.name.as_str()),
            Some("found")
        );
        assert!(second.runs_in_low_bit_mode(0x1010));

        // Without a store, discovery runs every time.
        let mut third = program();
        discover_or_replay(None, &mut third, fake_discovery(&runs));
        assert_eq!(runs.get(), 2);
        assert_eq!(third.state_fingerprint(), first.state_fingerprint());
    }

    #[test]
    fn a_replayed_outcome_keeps_sizes() {
        let (_dir, store) = temp_store();
        let sizing = |binary: &mut LoadedBinary| {
            binary.functions[0].size = 0x20;
            FunctionDiscoveryReport {
                extent_closed_count: 1,
                extent_open_count: 2,
                ..Default::default()
            }
        };
        let mut first = program();
        discover_or_replay(Some(store.clone()), &mut first, sizing);
        assert_eq!(store.counters().stores, 1);

        let mut second = program();
        let report = discover_or_replay(Some(store), &mut second, |_| {
            unreachable!("the stored outcome replays")
        });
        assert_eq!(second.functions[0].size, 0x20);
        assert_eq!(
            (report.extent_closed_count, report.extent_open_count),
            (1, 2)
        );
    }

    #[test]
    fn a_different_program_does_not_get_another_programs_outcome() {
        let (_dir, store) = temp_store();
        let runs = std::cell::Cell::new(0);
        let mut first = program();
        discover_or_replay(Some(store.clone()), &mut first, fake_discovery(&runs));

        // Same file, but loaded with one more symbol.
        let mut other = program();
        other
            .inner_mut()
            .global_symbols
            .insert(0x1030, "extra".into());
        discover_or_replay(Some(store.clone()), &mut other, fake_discovery(&runs));
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn an_outcome_the_replay_cannot_reproduce_is_not_stored() {
        let (_dir, store) = temp_store();
        let runs = std::cell::Cell::new(0);
        // This discovery also edits a table the stored outcome does not carry.
        let leaky = |binary: &mut LoadedBinary| {
            let report = fake_discovery(&runs)(binary);
            binary.inner_mut().image_base = 0x2000;
            report
        };
        let mut first = program();
        discover_or_replay(Some(store.clone()), &mut first, leaky);
        assert_eq!(store.counters().stores, 0, "nothing reproducible to store");

        let mut second = program();
        discover_or_replay(Some(store.clone()), &mut second, leaky);
        assert_eq!(runs.get(), 2, "discovery ran again");
        assert_eq!(second.image_base, 0x2000);
    }

    #[test]
    fn the_outcome_codec_round_trips_and_rejects_truncation() {
        let runs = std::cell::Cell::new(0);
        let mut binary = program();
        let report = fake_discovery(&runs)(&mut binary);
        let outcome = DiscoveryOutcome::of(&binary, &report);
        let mut out = Encoder::new();
        outcome.encode(&mut out);
        let payload = out.finish();

        let mut input = Decoder::new(&payload);
        let decoded = DiscoveryOutcome::decode(&mut input).expect("decodes");
        assert_eq!(input.finish(), Some(()));
        assert!(FunctionInfoList(&decoded.functions) == FunctionInfoList(&outcome.functions));
        assert_eq!(decoded.functions_sorted, outcome.functions_sorted);
        assert_eq!(decoded.low_bit_mode_starts, outcome.low_bit_mode_starts);
        assert_eq!(decoded.report, outcome.report);
        assert_eq!(decoded.state_after, outcome.state_after);

        for len in 0..payload.len() {
            let mut input = Decoder::new(&payload[..len]);
            assert!(
                DiscoveryOutcome::decode(&mut input).is_none(),
                "prefix of {len} bytes"
            );
        }
    }
}
