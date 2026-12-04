//! SLEIGH constructor coverage of the differential's cases.
//!
//! A mnemonic is many constructors (one per operand form, operand size and
//! prefix), and a spec bug lives in one of them, so coverage is counted per
//! constructor of the compiled frontend: which ones some compared case's
//! decode selected.

use std::collections::{BTreeMap, BTreeSet};

use fission_sleigh::runtime::{
    ConstructorKey, ConstructorTracer, RuntimeSleighFrontend, all_constructors,
};

/// The constructors cases reached, split by what became of the case.
#[derive(Default)]
pub struct Coverage {
    /// Selected by a case that was compared against the CPU (or, in a
    /// lift-only pass, that nothing excluded from comparison).
    pub compared: BTreeSet<ConstructorKey>,
    /// Selected only by cases the harness skips (branches, calls, userops,
    /// denied instructions), with the last reason seen.
    pub skipped: BTreeMap<ConstructorKey, String>,
}

impl Coverage {
    pub fn record_compared(&mut self, keys: impl IntoIterator<Item = ConstructorKey>) {
        for key in keys {
            self.skipped.remove(&key);
            self.compared.insert(key);
        }
    }

    pub fn record_skipped(&mut self, keys: impl IntoIterator<Item = ConstructorKey>, why: &str) {
        for key in keys {
            if !self.compared.contains(&key) {
                self.skipped.insert(key, why.to_string());
            }
        }
    }

    /// A per-family table: covered / total constructors, the families with
    /// the most uncovered constructors first.
    pub fn report(&self, sleigh: &RuntimeSleighFrontend, top: usize) -> String {
        let Some(compiled) = sleigh.compiled_frontend() else {
            return "no compiled frontend".into();
        };
        let mut families: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
        let mut files: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let (mut total, mut compared, mut skipped) = (0usize, 0usize, 0usize);
        for (key, c) in all_constructors(compiled) {
            total += 1;
            let hit = self.compared.contains(&key);
            let skip = self.skipped.contains_key(&key);
            compared += usize::from(hit);
            skipped += usize::from(skip);
            let fam = family(&key, c);
            let e = families.entry(fam).or_default();
            e.0 += 1;
            e.1 += usize::from(hit);
            e.2 += usize::from(skip);
            let file = source_file(c);
            let f = files.entry(file).or_default();
            f.0 += 1;
            f.1 += usize::from(hit);
        }
        let mut out = format!(
            "constructors: {compared}/{total} compared ({:.1}%), {skipped} reached only by skipped cases, {} never reached\n",
            100.0 * compared as f64 / total.max(1) as f64,
            total - compared - skipped
        );
        let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
        for why in self.skipped.values() {
            *reasons.entry(why.as_str()).or_default() += 1;
        }
        let mut reasons: Vec<_> = reasons.into_iter().collect();
        reasons.sort_by_key(|(r, n)| (std::cmp::Reverse(*n), *r));
        out.push_str(&format!(
            "skipped-only constructors by the reason last seen: {}\n",
            reasons
                .iter()
                .take(20)
                .map(|(r, n)| format!("{r}={n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.push_str("by source file (compared/total):\n");
        let mut files: Vec<_> = files.into_iter().collect();
        files.sort_by_key(|(_, (t, h))| std::cmp::Reverse(t - h));
        for (file, (t, h)) in files {
            out.push_str(&format!("  {file:<32} {h:>6}/{t:<6}\n"));
        }
        out.push_str(&format!(
            "largest uncovered families (uncovered = total - compared; skipped):\n"
        ));
        let mut fams: Vec<_> = families.into_iter().collect();
        fams.sort_by_key(|(name, (t, h, _))| (std::cmp::Reverse(t - h), name.clone()));
        for (name, (t, h, s)) in fams.into_iter().take(top) {
            out.push_str(&format!(
                "  {name:<48} {:>5} uncovered of {t:<5} ({s} skipped)\n",
                t - h
            ));
        }
        out
    }
}

pub fn source_file(c: &fission_sleigh::compiler::CompiledExecutableConstructor) -> String {
    c.sla_identity
        .as_ref()
        .map(|i| i.source_file.rsplit('/').next().unwrap_or("").to_string())
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| "?".into())
}

/// A constructor's family: the mnemonic and source file for the root table,
/// the table name for a subtable.
pub fn family(
    key: &ConstructorKey,
    c: &fission_sleigh::compiler::CompiledExecutableConstructor,
) -> String {
    if key.table == "instruction" {
        let m = c.mnemonic.trim();
        let m = if m.is_empty() { "<prefix/wrapper>" } else { m };
        format!("{} {}", source_file(c), m.to_ascii_uppercase())
    } else {
        format!("table {}", key.table)
    }
}

/// Constructor coverage of the case set alone, for both ISAs on any host
/// that builds this test: each case is lifted and run through the same
/// skip filters, but not executed. A constructor counts as compared when a
/// case that selects it reaches the comparison; on the real CPU a fault can
/// still drop it. `FISSION_NATIVE_DIFF_RANDOM` / `_SEED` as for the run;
/// `FISSION_NATIVE_DIFF_ISA` picks one ISA.
#[test]
#[ignore = "report: cargo nextest run -p fission-emulator --test native_differential --run-ignored only constructor_coverage --no-capture"]
fn constructor_coverage() {
    let seed = crate::env_u64("FISSION_NATIVE_DIFF_SEED", crate::DEFAULT_SEED);
    let random = crate::env_u64("FISSION_NATIVE_DIFF_RANDOM", crate::DEFAULT_RANDOM);
    let isa_filter = std::env::var("FISSION_NATIVE_DIFF_ISA").ok();
    for target in [
        &crate::target_x86_64::TARGET,
        &crate::target_aarch64::TARGET,
    ] {
        if isa_filter.as_deref().is_some_and(|i| i != target.isa.name) {
            continue;
        }
        let mut cov = lift_only_coverage(target, seed, random);
        let machine = lift_only_machine(target);
        println!(
            "== constructor coverage (lift only): {}, seed {seed:#x}, {} curated + {random} random",
            target.isa.name,
            (target.curated)().len()
        );
        println!("{}", cov.report(&machine.emu.sleigh, 40));
        let d = crate::directed::directed(target, &machine);
        let tracer = ConstructorTracer::new(&machine.emu.sleigh).expect("tracer");
        for bytes in d.found.values() {
            if let Some((keys, skip)) = lift_only_case(target, &machine, &tracer, bytes) {
                match skip {
                    None => cov.record_compared(keys),
                    Some(why) => cov.record_skipped(keys, &why),
                }
            }
        }
        println!(
            "== with the constructor-directed cases ({} constructors reached by the search, {} unselectable, {:.1}s, {} decodes):",
            d.found.len(),
            d.unselectable.len(),
            d.seconds,
            d.decodes
        );
        println!("{}", cov.report(&machine.emu.sleigh, 40));
        let mut never: BTreeMap<String, usize> = BTreeMap::new();
        let compiled = machine.emu.sleigh.compiled_frontend().expect("compiled");
        for (key, c) in all_constructors(compiled) {
            if !d.found.contains_key(&key) {
                *never.entry(family(&key, c)).or_default() += 1;
            }
        }
        let mut never: Vec<_> = never.into_iter().collect();
        never.sort_by_key(|(n, c)| (std::cmp::Reverse(*c), n.clone()));
        println!("never reached by the search, by family:");
        for (name, count) in never.into_iter().take(40) {
            println!("  {name:<48} {count}");
        }
    }
}

pub const LIFT_ONLY_PC: u64 = 0x7f00_0000_1000;

pub fn lift_only_machine(target: &crate::Target) -> crate::fission::FissionMachine {
    crate::fission::FissionMachine::new(
        target.isa,
        target.fixture,
        crate::native::buf_addr(),
        LIFT_ONLY_PC & !0xfff,
        crate::native::REGION_LEN,
    )
}

/// Why a case would not be compared, without running it: `None` when it
/// would be, with the constructors it selects.
pub fn lift_only_case(
    target: &crate::Target,
    machine: &crate::fission::FissionMachine,
    tracer: &ConstructorTracer,
    raw: &[u8],
) -> Option<(Vec<ConstructorKey>, Option<String>)> {
    let lifted = machine.lift(raw, LIFT_ONLY_PC)?;
    let bytes = &raw[..lifted.len];
    let keys = tracer
        .trace(bytes, LIFT_ONLY_PC)
        .map(|(t, _)| t.into_iter().map(|(k, _)| k).collect())
        .unwrap_or_default();
    let repeats = (target.repeats)(bytes, &lifted);
    let skip = crate::fission::control_flow_skip(&lifted, LIFT_ONLY_PC, machine, repeats)
        .or_else(|| (target.skip)(bytes, &lifted, machine));
    Some((keys, skip))
}

pub fn lift_only_coverage(target: &crate::Target, seed: u64, random: u64) -> Coverage {
    let machine = lift_only_machine(target);
    let tracer = ConstructorTracer::new(&machine.emu.sleigh).expect("tracer");
    let mut cov = Coverage::default();
    let mut add = |raw: &[u8]| {
        if let Some((keys, skip)) = lift_only_case(target, &machine, &tracer, raw) {
            match skip {
                None => cov.record_compared(keys),
                Some(why) => cov.record_skipped(keys, &why),
            }
        }
    };
    for c in (target.curated)() {
        add(&c.bytes);
    }
    let isa = target.isa.name;
    for i in 0..random {
        let case_id = format!("r:{i}");
        let mut rng = crate::rng::Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
        let bytes = (target.random_insn)(&mut rng);
        add(&bytes);
    }
    cov
}
