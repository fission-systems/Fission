//! A tree-free reference for constructor selection, and an exhaustive
//! differential of the runtime decision-tree walk against it.
//!
//! The reference does not read the shape of the decision tree. It takes the
//! union of every `(constructor, disjoint pattern)` pair the subtable's leaves
//! hold and selects, for an input, the pair that matches and specializes every
//! other matching pair of a different constructor -- the rule Ghidra's
//! `DecisionNode::orderPatterns` enforces (a spec with an unresolved overlap
//! fails to compile). The tree is only one way to reach that answer; which
//! field a node splits on is an optimisation, so the two must agree on every
//! input.
//!
//! The candidate pairs come from the tree's leaves, so a pair the tree dropped
//! from every leaf is invisible here; constructors absent from all leaves are
//! reported separately.
//!
//! Run (release; ignored by default):
//!   FISSION_REFSEL_ARCH=AARCH64 FISSION_REFSEL_COUNT=4294967296 \
//!   cargo test --release -p fission-sleigh --lib reference_selection -- --ignored --nocapture

use super::context::packed_context_bytes;
use super::selection::select_constructor;
use super::*;
use crate::compiler::spec_root_for_arch;

/// The frontend the runtime decodes with: its artifact, with lazily decoded
/// constructors (#1199 b2), written to and read back from a scratch cache.
fn runtime_frontend(spec: &std::path::Path) -> CompiledFrontend {
    let dir = std::env::temp_dir().join(format!("fission-refsel-{}", std::process::id()));
    crate::runtime::frontend_artifact::load_or_build_in(spec, &dir).expect("build artifact");
    let frontend =
        crate::runtime::frontend_artifact::load_or_build_in(spec, &dir).expect("read artifact");
    let _ = std::fs::remove_dir_all(&dir);
    frontend
}
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

const INSN_BYTES: usize = 8;
const CTX_BYTES: usize = 32;

#[derive(Clone, Debug)]
struct Alt {
    constructor_index: usize,
    /// Instruction bytes 0..8 relative to the cursor, big-endian packed.
    inst_mask: u64,
    inst_value: u64,
    /// Bytes the runtime must be able to read for this pattern to match.
    inst_required: usize,
    ctx_mask: [u8; CTX_BYTES],
    ctx_value: [u8; CTX_BYTES],
}

impl Alt {
    fn specializes(&self, other: &Alt) -> bool {
        if self.inst_mask & other.inst_mask != other.inst_mask
            || (self.inst_value ^ other.inst_value) & other.inst_mask != 0
        {
            return false;
        }
        (0..CTX_BYTES).all(|i| {
            self.ctx_mask[i] & other.ctx_mask[i] == other.ctx_mask[i]
                && (self.ctx_value[i] ^ other.ctx_value[i]) & other.ctx_mask[i] == 0
        })
    }
}

/// Unpack a pattern block into per-byte (mask, value), as
/// `decision::pattern_block_matches` reads it: word `i` covers bytes
/// `offset + 4i ..`, most significant byte first.
fn block_bytes(block: &CompiledPatternBlock) -> Option<Vec<(i64, u8, u8)>> {
    if block.nonzero_size < 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut remaining = block.nonzero_size as i64;
    for (index, mask) in block.mask_words.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let value = *block.value_words.get(index)?;
        let chunk = remaining.min(4);
        for b in 0..chunk {
            let shift = 24 - 8 * b;
            out.push((
                block.offset as i64 + 4 * index as i64 + b,
                (mask >> shift) as u8,
                (value >> shift) as u8,
            ));
        }
        remaining -= chunk;
    }
    (remaining == 0).then_some(out)
}

#[derive(Default)]
struct Universe {
    alts: Vec<Alt>,
    /// Pairs whose pattern cannot be expressed in the fast form.
    unsupported: usize,
    leaf_count: usize,
    synthesized_leaves: usize,
    constructors_absent_from_leaves: Vec<usize>,
}

fn flatten<'p>(pattern: &'p CompiledDisjointPattern, out: &mut Vec<&'p CompiledDisjointPattern>) {
    match pattern {
        CompiledDisjointPattern::Or(items) => items.iter().for_each(|p| flatten(p, out)),
        other => out.push(other),
    }
}

/// `decision::resolve_leaf_constructor`, restated.
fn leaf_constructor_index(
    subtable: &CompiledSubtableDefinition,
    entry: &crate::compiler::CompiledDecisionLeafEntry,
) -> Option<usize> {
    let index = if entry.subtable_id != 0 || !subtable.constructors_by_sla_id.is_empty() {
        if entry.subtable_id != 0
            && subtable.sla_subtable_id != 0
            && entry.subtable_id != subtable.sla_subtable_id
        {
            return None;
        }
        subtable
            .constructors_by_sla_id
            .get(&entry.constructor_id)
            .copied()
            .or_else(|| {
                subtable
                    .constructors
                    .position_of_constructor_id(entry.constructor_id)
            })?
    } else {
        entry.constructor_index
    };
    (index < subtable.constructors.len()).then_some(index)
}

fn build_universe(subtable: &CompiledSubtableDefinition) -> Universe {
    let mut universe = Universe::default();
    let mut seen = BTreeSet::new();
    let mut present = BTreeSet::new();
    for node in &subtable.decision_tree.nodes {
        if !matches!(node.probe, CompiledDecisionProbe::Terminal) {
            continue;
        }
        universe.leaf_count += 1;
        if node.leaf_entries.is_empty() && !node.leaf_constructor_indexes.is_empty() {
            universe.synthesized_leaves += 1;
        }
        for entry in &node.leaf_entries {
            let Some(constructor_index) = leaf_constructor_index(subtable, entry) else {
                universe.unsupported += 1;
                continue;
            };
            present.insert(constructor_index);
            let mut parts = Vec::new();
            flatten(&entry.pattern, &mut parts);
            for part in parts {
                let key = (constructor_index, format!("{part:?}"));
                if !seen.insert(key) {
                    continue;
                }
                let (inst, ctx) = match part {
                    CompiledDisjointPattern::Instruction(i) => (Some(i), None),
                    CompiledDisjointPattern::Context(c) => (None, Some(c)),
                    CompiledDisjointPattern::Combine {
                        context,
                        instruction,
                    } => (Some(instruction), Some(context)),
                    CompiledDisjointPattern::Or(_) => unreachable!(),
                };
                let mut alt = Alt {
                    constructor_index,
                    inst_mask: 0,
                    inst_value: 0,
                    inst_required: 0,
                    ctx_mask: [0; CTX_BYTES],
                    ctx_value: [0; CTX_BYTES],
                };
                let mut ok = true;
                if let Some(block) = inst {
                    match block_bytes(block) {
                        Some(bytes) => {
                            for (pos, m, v) in bytes {
                                if !(0..INSN_BYTES as i64).contains(&pos) {
                                    ok = false;
                                    break;
                                }
                                alt.inst_required = alt.inst_required.max(pos as usize + 1);
                                let shift = 56 - 8 * pos as u32;
                                alt.inst_mask |= u64::from(m) << shift;
                                alt.inst_value |= u64::from(v & m) << shift;
                            }
                        }
                        None => ok = false,
                    }
                }
                if let (true, Some(block)) = (ok, ctx) {
                    match block_bytes(block) {
                        Some(bytes) => {
                            for (pos, m, v) in bytes {
                                if !(0..CTX_BYTES as i64).contains(&pos) {
                                    ok = false;
                                    break;
                                }
                                alt.ctx_mask[pos as usize] = m;
                                alt.ctx_value[pos as usize] = v & m;
                            }
                        }
                        None => ok = false,
                    }
                }
                if !ok {
                    universe.unsupported += 1;
                    continue;
                }
                universe.alts.push(alt);
            }
        }
    }
    universe.constructors_absent_from_leaves = (0..subtable.constructors.len())
        .filter(|i| !present.contains(i))
        .collect();
    universe
}

fn context_matches(alt: &Alt, context: ContextWords) -> bool {
    (0..CTX_BYTES).all(|i| {
        alt.ctx_mask[i] == 0
            || packed_context_bytes(context, i as u32, 1)
                .map(|b| (b as u8) & alt.ctx_mask[i] == alt.ctx_value[i])
                .unwrap_or(false)
    })
}

/// The context the subtable is entered with, as a function of the input.
/// `default`: the frontend's default context. `aarch64`: the context
/// AArch64's root `:^instruction is ImmS_ImmR_TestSet=0 & ImmR & ImmS &
/// instruction [...]` sets before re-dispatching `instruction`, transcribed
/// from the spec (bit k of a context field is bit 31-k of word 0; SLEIGH
/// evaluates the expressions in signed 64-bit, and a 1-bit field keeps the
/// low bit).
#[derive(Clone, Copy)]
enum ContextFn {
    Default,
    Aarch64,
}

impl ContextFn {
    fn variants(self) -> usize {
        match self {
            Self::Default => 1,
            Self::Aarch64 => 32,
        }
    }

    fn variant(self, word: u64) -> usize {
        match self {
            Self::Default => 0,
            Self::Aarch64 => {
                let imms = ((word >> 10) & 0x3f) as i64;
                let immr = ((word >> 16) & 0x3f) as i64;
                let lt = ((imms - immr) >> 6) & 1;
                let eq = !((((imms - immr) >> 6) & 1) | (((immr - imms) >> 6) & 1)) & 1;
                let lt_m1 = (((imms - (immr - 1)) >> 6) & 1) & (((imms - (immr - 1)) >> 7) & 1);
                let ne1f = (((imms - 0x1f) >> 6) & 1) | (((0x1f - imms) >> 6) & 1);
                let ne3f = (((imms - 0x3f) >> 6) & 1) | (((0x3f - imms) >> 6) & 1);
                (lt | eq << 1 | lt_m1 << 2 | ne1f << 3 | ne3f << 4) as usize
            }
        }
    }

    fn context(self, default: ContextWords, variant: usize) -> ContextWords {
        match self {
            Self::Default => default,
            Self::Aarch64 => {
                let mut context = default;
                let v = variant as u32;
                let bits = 1 << 31
                    | (v & 1) << 30
                    | (v >> 1 & 1) << 29
                    | (v >> 2 & 1) << 28
                    | (v >> 3 & 1) << 27
                    | (v >> 4 & 1) << 26;
                context
                    .set_word(0, bits, 0xfc00_0000)
                    .expect("context word 0");
                context
            }
        }
    }
}

/// Buckets keyed on the instruction bits most often constrained. Every pair
/// goes into each bucket consistent with its values on those bits, so a
/// bucket holds exactly the pairs that can match an input landing in it.
struct Reference {
    alts: Vec<Alt>,
    bucket_bits: Vec<u32>,
    buckets: Vec<Vec<u32>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RefOutcome {
    NoMatch,
    Selected(usize),
    /// Matching pairs of different constructors, none specializing all.
    Unresolved(Vec<usize>),
}

impl Reference {
    fn new(alts: Vec<Alt>, bucket_bit_count: usize) -> Self {
        let mut counts: Vec<(usize, u32)> = (0..64u32)
            .map(|bit| {
                (
                    alts.iter().filter(|a| a.inst_mask >> bit & 1 == 1).count(),
                    bit,
                )
            })
            .collect();
        counts.sort_by(|a, b| b.cmp(a));
        let bucket_bits: Vec<u32> = counts
            .iter()
            .take(bucket_bit_count)
            .filter(|(c, _)| *c > 0)
            .map(|(_, b)| *b)
            .collect();
        let mut buckets = vec![Vec::new(); 1 << bucket_bits.len()];
        for (index, alt) in alts.iter().enumerate() {
            for (key, bucket) in buckets.iter_mut().enumerate() {
                let consistent = bucket_bits.iter().enumerate().all(|(k, &bit)| {
                    alt.inst_mask >> bit & 1 == 0
                        || (alt.inst_value >> bit & 1) as usize == (key >> k & 1)
                });
                if consistent {
                    bucket.push(index as u32);
                }
            }
        }
        Self {
            alts,
            bucket_bits,
            buckets,
        }
    }

    fn key(&self, x: u64) -> usize {
        self.bucket_bits
            .iter()
            .enumerate()
            .fold(0, |key, (k, &bit)| key | ((x >> bit & 1) as usize) << k)
    }

    fn select(&self, x: u64, available: usize, scratch: &mut Vec<u32>) -> RefOutcome {
        scratch.clear();
        for &index in &self.buckets[self.key(x)] {
            let alt = &self.alts[index as usize];
            if alt.inst_required <= available && x & alt.inst_mask == alt.inst_value {
                scratch.push(index);
            }
        }
        if scratch.is_empty() {
            return RefOutcome::NoMatch;
        }
        let mut winners = BTreeSet::new();
        for &p in scratch.iter() {
            let pa = &self.alts[p as usize];
            let dominates = scratch.iter().all(|&q| {
                let qa = &self.alts[q as usize];
                qa.constructor_index == pa.constructor_index || pa.specializes(qa)
            });
            if dominates {
                winners.insert(pa.constructor_index);
            }
        }
        match winners.len() {
            1 => RefOutcome::Selected(*winners.iter().next().unwrap()),
            _ => {
                let all: BTreeSet<usize> = scratch
                    .iter()
                    .map(|&i| self.alts[i as usize].constructor_index)
                    .collect();
                RefOutcome::Unresolved(all.into_iter().collect())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Category {
    Agree,
    BothNone,
    /// Runtime took a different constructor than the reference.
    Differ {
        reference: usize,
        runtime: usize,
        reference_runtime_ready: bool,
        reference_passes_constructor_matches: bool,
    },
    RuntimeNoneReferenceSome {
        reference: usize,
    },
    RuntimeSomeReferenceNone {
        runtime: usize,
    },
    ReferenceUnresolved {
        candidates: Vec<usize>,
        runtime: Option<usize>,
    },
    RuntimeError,
}

#[derive(Default)]
struct Tally {
    counts: BTreeMap<Category, (u64, Vec<u64>)>,
}

impl Tally {
    fn add(&mut self, category: Category, word: u64) {
        let slot = self.counts.entry(category).or_default();
        slot.0 += 1;
        if slot.1.len() < 4 {
            slot.1.push(word);
        }
    }

    fn merge(&mut self, other: Tally) {
        for (category, (count, examples)) in other.counts {
            let slot = self.counts.entry(category).or_default();
            slot.0 += count;
            for e in examples {
                if slot.1.len() < 4 {
                    slot.1.push(e);
                }
            }
        }
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|v| {
            let v = v.trim();
            v.strip_prefix("0x")
                .map(|h| u64::from_str_radix(h, 16))
                .unwrap_or_else(|| v.parse())
                .expect("numeric env var")
        })
        .unwrap_or(default)
}

fn describe(compiled: &CompiledFrontend, table: &str, index: usize) -> String {
    let c = compiled.subtables[table]
        .constructors
        .get(index)
        .expect("constructor decodes")
        .expect("index in range");
    format!("#{index} {} [{}]", c.mnemonic, c.source)
}

#[test]
#[ignore = "exhaustive differential; run explicitly in release"]
fn reference_selection_differential() {
    let arch = std::env::var("FISSION_REFSEL_ARCH").unwrap_or_else(|_| "AARCH64".into());
    let spec_name =
        std::env::var("FISSION_REFSEL_SPEC").unwrap_or_else(|_| format!("{arch}.slaspec"));
    let table = std::env::var("FISSION_REFSEL_TABLE").unwrap_or_else(|_| "instruction".into());
    let width = env_u64("FISSION_REFSEL_WIDTH", 4) as usize;
    let little_endian = env_u64("FISSION_REFSEL_LE", 1) == 1;
    let start = env_u64("FISSION_REFSEL_START", 0);
    let count = env_u64("FISSION_REFSEL_COUNT", 1 << 24);
    let stride = env_u64("FISSION_REFSEL_STRIDE", 1);
    let threads = env_u64("FISSION_REFSEL_THREADS", 12) as usize;
    let bucket_bit_count = env_u64("FISSION_REFSEL_BUCKET_BITS", 12) as usize;

    let spec = spec_root_for_arch(&arch).join(&spec_name);
    let t0 = std::time::Instant::now();
    let mut compiled = runtime_frontend(&spec);
    // Negative control: reverse every leaf's order in the runtime's copy, so a
    // general pattern is tried before the one that specializes it. The
    // reference is built from the same pairs and must now disagree.
    if std::env::var("FISSION_REFSEL_MUTATE_REVERSE_LEAVES").is_ok() {
        let mutated = compiled.subtables.get_mut(&table).expect("subtable exists");
        for node in &mut mutated.decision_tree.nodes {
            node.leaf_entries.reverse();
        }
        eprintln!("NEGATIVE CONTROL: leaf order reversed in the runtime tree");
    }
    let compiled = compiled;
    eprintln!(
        "frontend {} loaded in {:?}",
        compiled.entry_id,
        t0.elapsed()
    );
    let context_fn = match std::env::var("FISSION_REFSEL_CTXFN").as_deref() {
        Ok("aarch64") => ContextFn::Aarch64,
        _ => ContextFn::Default,
    };
    // Extra context bits forced on for every input (e.g. AArch64's
    // ShowPAC/PAC_clobber/ShowBTI/ShowMemTag = 0x780 in word 0).
    let or_word0 = env_u64("FISSION_REFSEL_CTX_OR_WORD0", 0) as u32;
    let params = RunParams {
        width,
        little_endian,
        start,
        count,
        stride,
        threads,
        bucket_bit_count,
        context_fn,
        or_word0,
    };
    let tables: Vec<String> = if table == "all" {
        let mut names: Vec<String> = compiled.subtables.keys().cloned().collect();
        names.sort();
        names
    } else {
        vec![table]
    };
    let mut total = 0u64;
    for table in &tables {
        total += run_table(&compiled, table, &params);
    }
    println!(
        "REFSEL grand total disagreements: {total} over {} table(s)",
        tables.len()
    );
}

struct RunParams {
    width: usize,
    little_endian: bool,
    start: u64,
    count: u64,
    stride: u64,
    threads: usize,
    bucket_bit_count: usize,
    context_fn: ContextFn,
    or_word0: u32,
}

fn run_table(compiled: &CompiledFrontend, table: &String, params: &RunParams) -> u64 {
    let RunParams {
        width,
        little_endian,
        start,
        count,
        stride,
        threads,
        bucket_bit_count,
        context_fn,
        or_word0,
    } = *params;
    let subtable = compiled
        .subtables
        .get(table.as_str())
        .expect("subtable exists");
    let universe = build_universe(subtable);
    eprintln!(
        "table {table}: {} constructors, {} leaves ({} synthesized), {} pairs, {} unsupported, absent from leaves: {:?}",
        subtable.constructors.len(),
        universe.leaf_count,
        universe.synthesized_leaves,
        universe.alts.len(),
        universe.unsupported,
        universe.constructors_absent_from_leaves,
    );
    let variants: Vec<(ContextWords, Reference)> = (0..context_fn.variants())
        .map(|variant| {
            let mut context = context_fn.context(compiled.default_context, variant);
            if or_word0 != 0 {
                context
                    .set_word(0, or_word0, or_word0)
                    .expect("context word 0");
            }
            let alts: Vec<Alt> = universe
                .alts
                .iter()
                .filter(|alt| context_matches(alt, context))
                .cloned()
                .collect();
            (context, Reference::new(alts, bucket_bit_count))
        })
        .collect();
    let mut known_mask = compiled.default_context_known_mask;
    if matches!(context_fn, ContextFn::Aarch64) {
        known_mask
            .set_word(0, 0xfc00_0000 | or_word0, 0xfc00_0000 | or_word0)
            .expect("known mask word 0");
    }
    for (variant, (context, reference)) in variants.iter().enumerate() {
        let biggest = reference.buckets.iter().map(Vec::len).max().unwrap_or(0);
        eprintln!(
            "variant {variant} ctx={:#010x}: {} pairs, {} buckets on bits {:?}, largest {biggest}",
            context.words()[0],
            reference.alts.len(),
            reference.buckets.len(),
            reference.bucket_bits
        );
    }

    let done = AtomicU64::new(0);
    let t1 = std::time::Instant::now();
    let per_thread = count.div_ceil(threads as u64);
    let mut tally = Tally::default();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads as u64)
            .map(|t| {
                let (variants, done) = (&variants, &done);
                let known_mask = known_mask;
                scope.spawn(move || {
                    let mut tally = Tally::default();
                    let mut scratch = Vec::new();
                    let first = t * per_thread;
                    let last = ((t + 1) * per_thread).min(count);
                    for i in first..last {
                        let word = start.wrapping_add(i.wrapping_mul(stride))
                            & ((1u64 << (8 * width)) - 1);
                        let mut bytes = [0u8; 8];
                        for b in 0..width {
                            let shift = if little_endian {
                                8 * b
                            } else {
                                8 * (width - 1 - b)
                            };
                            bytes[b] = (word >> shift) as u8;
                        }
                        let x = u64::from_be_bytes(bytes);
                        let (context, reference) = &variants[context_fn.variant(word)];
                        let ref_outcome = reference.select(x, width, &mut scratch);

                        let mut ctx =
                            CompiledInstructionContext::parse(&bytes[..width], 0).expect("context");
                        ctx.context_register = *context;
                        ctx.context_known_mask = known_mask;
                        let runtime = select_constructor(compiled, table, &ctx);
                        let category =
                            match (runtime, ref_outcome) {
                                (Err(_), _) => Category::RuntimeError,
                                (Ok(rt), RefOutcome::Unresolved(candidates)) => {
                                    Category::ReferenceUnresolved {
                                        candidates,
                                        runtime: rt.map(|s| s.constructor_index),
                                    }
                                }
                                (Ok(None), RefOutcome::NoMatch) => Category::BothNone,
                                (Ok(None), RefOutcome::Selected(r)) => {
                                    Category::RuntimeNoneReferenceSome { reference: r }
                                }
                                (Ok(Some(s)), RefOutcome::NoMatch) => {
                                    Category::RuntimeSomeReferenceNone {
                                        runtime: s.constructor_index,
                                    }
                                }
                                (Ok(Some(s)), RefOutcome::Selected(r)) => {
                                    if s.constructor_index == r {
                                        Category::Agree
                                    } else {
                                        let rc = compiled.subtables[table.as_str()]
                                            .constructors
                                            .get(r)
                                            .expect("constructor decodes")
                                            .expect("index in range");
                                        Category::Differ {
                                            reference: r,
                                            runtime: s.constructor_index,
                                            reference_runtime_ready: rc.runtime_ready,
                                            reference_passes_constructor_matches:
                                                constructor_matches(&ctx, rc).is_ok(),
                                        }
                                    }
                                }
                            };
                        tally.add(category, word);
                        if i & 0xff_ffff == 0xff_ffff {
                            let n = done.fetch_add(1 << 24, Ordering::Relaxed) + (1 << 24);
                            eprintln!(
                                "progress {n}/{count} ({:.1}%) {:?}",
                                100.0 * n as f64 / count as f64,
                                t1.elapsed()
                            );
                        }
                    }
                    tally
                })
            })
            .collect();
        for handle in handles {
            tally.merge(handle.join().expect("worker"));
        }
    });
    let elapsed = t1.elapsed();
    eprintln!(
        "checked {count} inputs in {elapsed:?} ({:.0} ns/input/thread)",
        elapsed.as_nanos() as f64 * threads as f64 / count as f64
    );

    let mut disagreements = 0u64;
    for (category, (n, examples)) in &tally.counts {
        let examples: Vec<String> = examples.iter().map(|w| format!("{w:#0x}")).collect();
        let label = match category {
            Category::Agree | Category::BothNone => format!("{category:?}"),
            Category::Differ {
                reference,
                runtime,
                reference_runtime_ready,
                reference_passes_constructor_matches,
            } => format!(
                "Differ ref={} rt={} ref_ready={reference_runtime_ready} ref_ctor_matches={reference_passes_constructor_matches}",
                describe(compiled, &table, *reference),
                describe(compiled, &table, *runtime)
            ),
            Category::RuntimeNoneReferenceSome { reference } => format!(
                "RuntimeNone ref={}",
                describe(compiled, &table, *reference)
            ),
            Category::RuntimeSomeReferenceNone { runtime } => {
                format!("ReferenceNone rt={}", describe(compiled, &table, *runtime))
            }
            Category::ReferenceUnresolved {
                candidates,
                runtime,
            } => format!(
                "Unresolved {:?} rt={:?}",
                candidates
                    .iter()
                    .map(|c| describe(compiled, &table, *c))
                    .collect::<Vec<_>>(),
                runtime.map(|r| describe(compiled, &table, r))
            ),
            Category::RuntimeError => "RuntimeError".into(),
        };
        if !matches!(category, Category::Agree | Category::BothNone) {
            disagreements += n;
        }
        println!("REFSEL [{table}] {n:>12} {label} e.g. {examples:?}");
    }
    println!("REFSEL [{table}] disagreements: {disagreements} of {count}");
    disagreements
}

/// Single-thread cost of the two selectors on the same inputs: the runtime
/// decision-tree walk, and the tree-free bucketed reference. Root table of
/// AArch64 with the re-dispatch context, inputs spread over the 32-bit space.
#[test]
#[ignore = "timing; run explicitly in release"]
fn reference_selection_timing() {
    let spec = spec_root_for_arch("AARCH64").join("AARCH64.slaspec");
    let compiled = runtime_frontend(&spec);
    let count = env_u64("FISSION_REFSEL_COUNT", 1 << 24);
    let bucket_bit_count = env_u64("FISSION_REFSEL_BUCKET_BITS", 12) as usize;
    let subtable = &compiled.subtables["instruction"];
    let universe = build_universe(subtable);
    let context_fn = ContextFn::Aarch64;
    let variants: Vec<(ContextWords, Reference)> = (0..context_fn.variants())
        .map(|variant| {
            let context = context_fn.context(compiled.default_context, variant);
            let alts = universe
                .alts
                .iter()
                .filter(|alt| context_matches(alt, context))
                .cloned()
                .collect();
            (context, Reference::new(alts, bucket_bit_count))
        })
        .collect();
    let mut known_mask = compiled.default_context_known_mask;
    known_mask.set_word(0, 0xfc00_0000, 0xfc00_0000).unwrap();
    let words: Vec<u64> = (0..count)
        .map(|i| i.wrapping_mul(0x9E37_79B1) & 0xffff_ffff)
        .collect();

    let rounds = env_u64("FISSION_REFSEL_ROUNDS", 7);
    let mut scratch = Vec::new();
    let mut reference_runs = Vec::new();
    let mut runtime_runs = Vec::new();
    let mut checksums = (0usize, 0usize);
    // Alternate the two so machine load hits both alike; report the minimum.
    for _ in 0..rounds {
        let t = std::time::Instant::now();
        let mut acc = 0usize;
        for &word in &words {
            let x = u64::from(word as u32).swap_bytes() & 0xffff_ffff_0000_0000;
            let (_, reference) = &variants[context_fn.variant(word)];
            if let RefOutcome::Selected(c) = reference.select(x, 4, &mut scratch) {
                acc = acc.wrapping_add(c);
            }
        }
        reference_runs.push(t.elapsed().as_nanos() as f64 / count as f64);
        checksums.0 = std::hint::black_box(acc);

        let t = std::time::Instant::now();
        let mut acc = 0usize;
        for &word in &words {
            let bytes = (word as u32).to_le_bytes();
            let (context, _) = &variants[context_fn.variant(word)];
            let mut ctx = CompiledInstructionContext::parse(&bytes, 0).unwrap();
            ctx.context_register = *context;
            ctx.context_known_mask = known_mask;
            if let Ok(Some(s)) = select_constructor(&compiled, "instruction", &ctx) {
                acc = acc.wrapping_add(s.constructor_index);
            }
        }
        runtime_runs.push(t.elapsed().as_nanos() as f64 / count as f64);
        checksums.1 = std::hint::black_box(acc);
    }
    assert_eq!(
        checksums.0, checksums.1,
        "the two selectors must pick the same constructors"
    );
    let min = |v: &[f64]| v.iter().cloned().fold(f64::INFINITY, f64::min);
    let (runtime_ns, reference_ns) = (min(&runtime_runs), min(&reference_runs));
    println!("REFSEL runtime rounds {runtime_runs:.0?}");
    println!("REFSEL reference rounds {reference_runs:.0?}");
    println!(
        "REFSEL timing over {count} inputs, one thread: runtime tree walk {runtime_ns:.0} ns/input, bucketed reference ({bucket_bit_count} bits) {reference_ns:.0} ns/input"
    );
}
