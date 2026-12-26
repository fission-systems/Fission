//! Emulator observation of source-derived bytes at sink call sites.
//!
//! `sandbox --taint-evidence STORE` sets breakpoints at the sink call sites
//! that `leads` found, reads each checked argument's register/stack slot and
//! the memory it points to, and records the taint labels it sees as claims
//! in the evidence ledger. Matching happens later in `sast --evidence`.

use anyhow::Result;
use fission_analysis_kernel::{ImageView, store};
use fission_emulator::core::Emulator;
use fission_evidence::{
    ContentDigest, DecodeContext, Entity, Evidence, FunctionKey, ImageBytes, InsertOutcome,
    Predicate, Producer, RunId, Scope, SourceKind, Value,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::call_leads::{LeadsBudgets, LeadsQuery, analyze_call_leads};
use fission_static::analysis::sast::catalog::{default_check_sinks, default_check_sources};

#[derive(Debug, Clone)]
pub(crate) struct SinkSlot {
    pub slot: usize,
    pub storage: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SinkSite {
    pub call_site: u64,
    pub function_address: u64,
    pub sink: String,
    pub slots: Vec<SinkSlot>,
}

#[derive(Debug, Clone)]
pub(crate) struct TaintObservation {
    pub call_site: u64,
    pub function_address: u64,
    pub sink: String,
    pub slot: usize,
    pub labels: Vec<String>,
    pub bytes_checked: u64,
}

/// Sink call sites and their reported argument slots, from the same `leads`
/// facts the static SAST report uses.
pub(crate) fn collect_sink_sites(binary: &LoadedBinary) -> Result<Vec<SinkSite>> {
    let query = LeadsQuery {
        sinks: default_check_sinks(),
        sources: default_check_sources(),
        budgets: LeadsBudgets::default(),
    };
    let report = analyze_call_leads(binary, &query)
        .map_err(|error| anyhow::anyhow!("taint observation: leads failed: {error}"))?;
    let mut sites = Vec::new();
    for site in report.sites {
        let Some(function) = site.function else {
            continue;
        };
        if site.unanalyzed.is_some() || site.arguments.is_empty() {
            continue;
        }
        sites.push(SinkSite {
            call_site: site.call_site,
            function_address: function.address,
            sink: site.sink,
            slots: site
                .arguments
                .iter()
                .map(|argument| SinkSlot {
                    slot: argument.slot,
                    storage: argument.storage.clone(),
                })
                .collect(),
        });
    }
    Ok(sites)
}

/// Inspect every sink site at `pc` and record slots whose value or pointed-to
/// memory carries taint labels.
pub(crate) fn observe_at_pc(
    emulator: &mut Emulator,
    pc: u64,
    sites: &[SinkSite],
    observations: &mut Vec<TaintObservation>,
) {
    for site in sites.iter().filter(|site| site.call_site == pc) {
        for slot in &site.slots {
            let (labels, bytes_checked) = observe_slot(emulator, &slot.storage);
            if labels.is_empty() {
                continue;
            }
            if let Some(existing) = observations.iter_mut().find(|observation| {
                observation.call_site == site.call_site
                    && observation.sink == site.sink
                    && observation.slot == slot.slot
            }) {
                existing.labels.extend(labels);
                existing.labels.sort();
                existing.labels.dedup();
                existing.bytes_checked = existing.bytes_checked.max(bytes_checked);
            } else {
                observations.push(TaintObservation {
                    call_site: site.call_site,
                    function_address: site.function_address,
                    sink: site.sink.clone(),
                    slot: slot.slot,
                    labels,
                    bytes_checked,
                });
            }
        }
    }
}

fn observe_slot(emulator: &mut Emulator, storage: &str) -> (Vec<String>, u64) {
    let mut labels = Vec::new();
    let pointer = if let Some(offset_text) = storage.strip_prefix("stack+") {
        let offset: i64 = offset_text.parse().unwrap_or(0);
        let Ok(sp) = emulator.read_register_u64(&emulator.arch.sp_reg) else {
            return (labels, 0);
        };
        let address = (sp as i64).wrapping_add(offset) as u64;
        let pointer_size = emulator.arch.pointer_size as usize;
        labels.extend(emulator.memory_taint_labels(address, pointer_size as u64));
        let ram = emulator.state.ram_space();
        let bytes = emulator
            .state
            .read_space_readonly(ram, address, pointer_size)
            .unwrap_or_default();
        decode_u64(&bytes, emulator.state.spaces_layout.big_endian).unwrap_or(0)
    } else {
        labels.extend(emulator.register_taint_labels(storage));
        emulator.read_register_u64(storage).unwrap_or(0)
    };
    let (pointee_labels, checked) = pointee_labels(emulator, pointer);
    labels.extend(pointee_labels);
    labels.sort();
    labels.dedup();
    (labels, checked)
}

fn decode_u64(bytes: &[u8], big_endian: bool) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    if big_endian {
        for byte in bytes {
            value = (value << 8) | u64::from(*byte);
        }
    } else {
        for byte in bytes.iter().rev() {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Some(value)
}

/// Taint labels in the C string or up to 256 bytes a pointer argument points
/// at. Reads only readable guest pages; an unmapped pointer is clean here.
fn pointee_labels(emulator: &Emulator, pointer: u64) -> (Vec<String>, u64) {
    if pointer < 0x1000 {
        return (Vec::new(), 0);
    }
    let ram = emulator.state.ram_space();
    let mut labels = Vec::new();
    let mut checked = 0u64;
    for chunk in 0..4u64 {
        let address = match pointer.checked_add(chunk * 64) {
            Some(address) => address,
            None => break,
        };
        let Ok(bytes) = emulator.state.read_space_readonly(ram, address, 64) else {
            break;
        };
        let mut length = 0usize;
        for byte in &bytes {
            length += 1;
            if *byte == 0 {
                break;
            }
        }
        if length > 0 {
            labels.extend(emulator.memory_taint_labels(address, length as u64));
            checked += length as u64;
        }
        if length < 64 {
            break;
        }
    }
    labels.sort();
    labels.dedup();
    (labels, checked)
}

pub(crate) fn run_id(
    image: &ImageView<'_>,
    inputs: &ContentDigest,
    outcome: &str,
    instructions: u64,
    control_complete: bool,
) -> RunId {
    let material = serde_json::json!({
        "image": image.identity().content.as_str(),
        "inputs": inputs.as_str(),
        "outcome": outcome,
        "instructions": instructions,
        "control_tracking_complete": control_complete,
    });
    RunId(ContentDigest::of(material.to_string().as_bytes()))
}

/// Add observations to the evidence ledger, returning `(added, duplicate)`.
pub(crate) fn write_observations(
    store_path: &std::path::Path,
    image: &ImageView<'_>,
    observations: &[TaintObservation],
    assumptions: std::collections::BTreeSet<String>,
    run: RunId,
) -> Result<(usize, usize)> {
    let mut claims = Vec::new();
    for observation in observations {
        let Some(function_offset) = image.offset_of(observation.function_address) else {
            continue;
        };
        let Some(call_site_offset) = image.offset_of(observation.call_site) else {
            continue;
        };
        claims.push(Evidence {
            entity: Entity::Function(FunctionKey {
                image: image.identity().clone(),
                entry_offset: function_offset,
                decode: DecodeContext::default(),
            }),
            predicate: Predicate::TaintedSinkArgument,
            value: Value::TaintedSinkArgument {
                call_site_offset,
                sink: observation.sink.clone(),
                slot: observation.slot,
                labels: observation.labels.clone(),
                bytes_checked: observation.bytes_checked,
            },
            source: SourceKind::RuntimeObservation,
            scope: Scope::Run {
                run: run.clone(),
                process: 1,
                thread: 1,
                epoch: 0,
            },
            producer: Producer {
                name: "fission-emulator".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            dependencies: std::collections::BTreeSet::new(),
            assumptions: assumptions.clone(),
        });
    }
    let (added, duplicate) = store::update(
        store_path,
        |ledger| -> Result<(usize, usize), fission_analysis_kernel::KernelError> {
            let mut added = 0usize;
            let mut duplicate = 0usize;
            for claim in claims {
                match ledger.insert(claim)? {
                    InsertOutcome::Added => added += 1,
                    InsertOutcome::Duplicate => duplicate += 1,
                }
            }
            Ok((added, duplicate))
        },
    )
    .map_err(|error| anyhow::anyhow!("taint evidence store: {error}"))?;
    Ok((added, duplicate))
}

/// Human-readable summary for `sandbox --verbose` / logs.
pub(crate) fn describe(outcome: &str, observations: usize) -> String {
    format!("taint observation: {observations} slot(s), stop={outcome}")
}
