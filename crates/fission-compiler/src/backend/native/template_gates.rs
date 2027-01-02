//! Checks on the generated tables. The generator and the proof are tests of
//! this crate, so that what they check is what is compiled into it.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use fission_sleigh::instruction_form::{
    Domain, Form, Generator, InstructionTemplate, Prover, TableHeader, render_table,
};
use fission_sleigh::runtime::{Base, ConstructorTracer, Operand, RuntimeSleighFrontend};

mod selection;

use super::asm::Reg;
use super::tables::{aarch64, riscv64};
use super::target::{AARCH64, RISCV64};

struct Target {
    language: &'static str,
    form_type: &'static str,
    alu_operand: fn(Reg) -> Operand,
    scratch_flags: &'static [&'static str],
    /// What `llvm-mc` calls the language.
    assembler: &'static [&'static str],
    forms: &'static [Form],
    file: &'static str,
    header: &'static TableHeader,
    templates: &'static [InstructionTemplate],
}

const TARGETS: [Target; 2] = [
    Target {
        language: "AARCH64:LE:64:v8A",
        assembler: &["-triple=aarch64"],
        form_type: "A64",
        alu_operand: super::aarch64::alu_operand,
        // SBIT_CZNO promotes these scratch bytes to architectural flags
        // only for flag-setting instructions. Never permit NG, ZR, CY or OV.
        scratch_flags: &["tmpCY", "tmpOV", "tmpNG", "tmpZR"],
        forms: AARCH64.forms,
        file: "aarch64.rs",
        header: &aarch64::HEADER,
        templates: AARCH64.templates,
    },
    Target {
        language: "RISCV:LE:64:default",
        assembler: &["-triple=riscv64", "-mattr=+m"],
        form_type: "Rv64",
        alu_operand: super::riscv64::alu_operand,
        scratch_flags: &[],
        forms: RISCV64.forms,
        file: "riscv64.rs",
        header: &riscv64::HEADER,
        templates: RISCV64.templates,
    },
];

/// Where the proof writes its words: a page's last instruction, so that the
/// next one is on another page.
const PROOF_ADDRESS: u64 = 0x1000_0ffc;

/// The table of `forms`, or every form that has no template.
fn generate(language: &str, forms: &[Form]) -> Result<String, String> {
    let frontend =
        RuntimeSleighFrontend::new_uncached(language).map_err(|error| format!("{error:#}"))?;
    let generator = Generator::new(&frontend).map_err(|error| format!("{error:#}"))?;
    let mut templates: Vec<(&str, InstructionTemplate)> = Vec::new();
    let mut failures = Vec::new();
    for form in forms {
        match generator.derive(form) {
            Ok(template) => templates.push((form.name, template)),
            Err(error) => failures.push(error.to_string()),
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n"));
    }
    let header = TableHeader::current(&frontend).map_err(|error| format!("{error:#}"))?;
    Ok(render_table(&header, &templates))
}

/// With `UPDATE_TEMPLATES=1`, writes the tables first.
#[test]
#[ignore = "regenerates both tables"]
fn the_tables_are_what_generation_produces() {
    let update = std::env::var_os("UPDATE_TEMPLATES").is_some();
    // Read at run time: the compile cache is shared between checkouts.
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("run by cargo");
    let mut wrong = Vec::new();
    for Target {
        language,
        forms,
        file,
        ..
    } in TARGETS
    {
        let table = match generate(language, forms) {
            Ok(table) => table,
            Err(failures) => {
                wrong.push(format!("{language}:\n{failures}"));
                continue;
            }
        };
        let path = Path::new(&manifest)
            .join("src/backend/native/tables")
            .join(file);
        if update {
            std::fs::write(&path, &table).expect("write the table");
        }
        if std::fs::read_to_string(&path).expect("read the table") != table {
            wrong.push(format!(
                "{} is not what generation produces; write it with UPDATE_TEMPLATES=1",
                path.display()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Shard `shard` of the proof: every word of every form of both targets whose
/// index is `shard` modulo the number of [`SHARDS`].
fn prove(shard: u64) {
    let started = Instant::now();
    let mut words = 0;
    let mut failures = Vec::new();
    for target in TARGETS {
        let frontend = RuntimeSleighFrontend::new_uncached(target.language).expect("the spec");
        let current = TableHeader::current(&frontend).expect("the spec's digest");
        assert_eq!(
            &current, target.header,
            "{} is of another spec",
            target.file
        );
        assert_eq!(
            target.forms.len(),
            target.templates.len(),
            "{}",
            target.file
        );
        let prover = Prover::new(&frontend).expect("a prover");
        for (form, template) in target.forms.iter().zip(target.templates) {
            match prover.check_shard(form, template, PROOF_ADDRESS, shard, SHARDS.len() as u64) {
                Ok(checked) => words += checked,
                Err(failure) => failures.push(failure.to_string()),
            }
        }
    }
    println!(
        "shard {shard:02}: {words} words in {:.0} s",
        started.elapsed().as_secs_f64()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

macro_rules! proof_shards {
    ($($name:ident: $shard:literal,)*) => {
        /// The parts the proof is split into, one test each.
        const SHARDS: &[u64] = &[$($shard),*];

        $(
            #[test]
            #[ignore = "exhaustive: runs in the template-proof job"]
            fn $name() {
                prove($shard);
            }
        )*
    };
}

proof_shards! {
    proof_shard_00: 0,
    proof_shard_01: 1,
    proof_shard_02: 2,
    proof_shard_03: 3,
    proof_shard_04: 4,
    proof_shard_05: 5,
    proof_shard_06: 6,
    proof_shard_07: 7,
    proof_shard_08: 8,
    proof_shard_09: 9,
    proof_shard_10: 10,
    proof_shard_11: 11,
    proof_shard_12: 12,
    proof_shard_13: 13,
    proof_shard_14: 14,
    proof_shard_15: 15,
    proof_shard_16: 16,
    proof_shard_17: 17,
    proof_shard_18: 18,
    proof_shard_19: 19,
    proof_shard_20: 20,
    proof_shard_21: 21,
    proof_shard_22: 22,
    proof_shard_23: 23,
    proof_shard_24: 24,
    proof_shard_25: 25,
    proof_shard_26: 26,
    proof_shard_27: 27,
    proof_shard_28: 28,
    proof_shard_29: 29,
    proof_shard_30: 30,
    proof_shard_31: 31,
}

/// [`prove`] splits the words by the number of parts listed, so a part listed
/// twice, or out of range, leaves another without a test.
#[test]
fn every_part_of_the_proof_has_a_test() {
    assert!(SHARDS.iter().copied().eq(0..SHARDS.len() as u64));
}

/// The indices of the values an operand is checked at whatever else is drawn:
/// the ends of its domain or of each range, its base value, and 0 and -1 where
/// the domain has them.
fn corners(domain: &Domain) -> BTreeSet<u64> {
    let count = domain.count();
    let mut indices = BTreeSet::from([0, count / 3, count - 1]);
    if let Domain::Integers(ranges)
    | Domain::Address {
        displacements: ranges,
        ..
    } = domain
    {
        let mut first = 0;
        for range in *ranges {
            let last = range.max.wrapping_sub(range.min) as u64 / range.stride;
            indices.extend([first, first + last]);
            for value in [0_i64, -1] {
                let from = value.wrapping_sub(range.min) as u64;
                if (range.min..=range.max).contains(&value) && from % range.stride == 0 {
                    indices.insert(first + from / range.stride);
                }
            }
            first += last + 1;
        }
    }
    indices
}

/// Each operand of `form` at each of its corners, the others at their base,
/// then `drawn` tuples from anywhere in the form, the same every run.
fn tuples(form: &Form, drawn: u64) -> Vec<Vec<Operand>> {
    let base: Vec<Operand> = form
        .domains
        .iter()
        .map(|domain| domain.operand(domain.count() / 3, PROOF_ADDRESS))
        .collect();
    let mut tuples = vec![base.clone()];
    for (position, domain) in form.domains.iter().enumerate() {
        for index in corners(domain) {
            let mut tuple = base.clone();
            tuple[position] = domain.operand(index, PROOF_ADDRESS);
            tuples.push(tuple);
        }
    }
    // SplitMix64: any fixed sequence will do.
    let mut state: u64 = 7;
    for _ in 0..drawn {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        tuples.push(form.operands((z ^ (z >> 31)) % form.count(), PROOF_ADDRESS));
    }
    tuples
}

/// What the pull-request check can afford: the tables are of this spec, and the
/// corners of these forms and a few other words encode and read back. A domain
/// narrowed without regeneration passes here; the proof compares domains.
#[test]
fn the_tables_match_their_declarations() {
    let mut wrong = Vec::new();
    for target in TARGETS {
        let frontend = RuntimeSleighFrontend::new_uncached(target.language).expect("the spec");
        let current = TableHeader::current(&frontend).expect("the spec's digest");
        if &current != target.header {
            wrong.push(format!(
                "{} is of spec {}, and {} is now {}; write it with UPDATE_TEMPLATES=1",
                target.file, target.header.spec_digest, target.language, current.spec_digest
            ));
            continue;
        }
        if target.forms.len() != target.templates.len() {
            wrong.push(format!(
                "{} has {} templates for {} forms",
                target.file,
                target.templates.len(),
                target.forms.len()
            ));
            continue;
        }
        let prover = Prover::new(&frontend).expect("a prover");
        for (form, template) in target.forms.iter().zip(target.templates) {
            let checked = prover
                .regions(form, template, PROOF_ADDRESS)
                .and_then(|mut regions| {
                    tuples(form, 64).iter().try_for_each(|operands| {
                        prover.check_word(form, template, operands, PROOF_ADDRESS, &mut regions)
                    })
                });
            if let Err(failure) = checked {
                wrong.push(format!("{}: {failure}", target.file));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every address form across the address space. Named with the shards so that
/// the job that runs them runs this.
#[test]
#[ignore = "exhaustive: runs in the template-proof job"]
fn proof_shard_addresses() {
    let mut words = 0;
    let mut failures = Vec::new();
    for target in TARGETS {
        let frontend = RuntimeSleighFrontend::new_uncached(target.language).expect("the spec");
        let prover = Prover::new(&frontend).expect("a prover");
        for (form, template) in target.forms.iter().zip(target.templates) {
            match prover.check_addresses(form, template) {
                Ok(checked) => words += checked,
                Err(failure) => failures.push(failure.to_string()),
            }
        }
    }
    println!("addresses: {words} words");
    assert!(words > 0, "no form has an address");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The text of `word` as the tables print it, with a target written as its
/// distance from what it is relative to, which is how an assembler takes it.
fn assembly(
    tracer: &ConstructorTracer,
    form: &Form,
    operands: &[Operand],
    word: u32,
) -> Result<String, String> {
    let mut bytes = [0; 20];
    bytes[..4].copy_from_slice(&word.to_le_bytes());
    let witness = tracer
        .witness(&bytes, PROOF_ADDRESS)
        .map_err(|error| format!("{error:#}"))?;
    let mut text = witness.operands_text;
    for (domain, operand) in form.domains.iter().zip(operands) {
        let (Domain::Address { base, .. }, Operand::Address(target)) = (domain, operand) else {
            continue;
        };
        let from = match base {
            Base::Instruction => PROOF_ADDRESS,
            Base::Page => PROOF_ADDRESS & !0xfff,
        };
        let written = format!("0x{target:x}");
        if !text.ends_with(&written) {
            return Err(format!("`{text}` does not end in the target {written}"));
        }
        text.truncate(text.len() - written.len());
        text.push_str(&(target.wrapping_sub(from) as i64).to_string());
    }
    Ok(format!("{} {text}", witness.mnemonic))
}

/// What `llvm-mc` assembles from each of `lines`.
fn assemble(llvm_mc: &Path, triple: &[&str], lines: &[String]) -> Result<Vec<u32>, String> {
    let source = std::env::temp_dir().join(format!(
        "fission-templates-{}-{}.s",
        std::process::id(),
        triple[0].trim_start_matches("-triple=")
    ));
    let mut file = std::fs::File::create(&source).map_err(|error| error.to_string())?;
    for line in lines {
        writeln!(file, "{line}").map_err(|error| error.to_string())?;
    }
    drop(file);
    let output = Command::new(llvm_mc)
        .args(triple)
        .arg("-show-encoding")
        .arg(&source)
        .output()
        .map_err(|error| format!("run {}: {error}", llvm_mc.display()))?;
    let _ = std::fs::remove_file(&source);
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        return Err(errors.lines().take(20).collect::<Vec<_>>().join("\n"));
    }
    let words: Vec<u32> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once("encoding: [")?.1.split_once(']'))
        .map(|(bytes, _)| {
            bytes
                .split(',')
                .rev()
                .try_fold(0u32, |word, byte| {
                    u8::from_str_radix(byte.trim_start_matches("0x"), 16)
                        .map(|byte| word << 8 | u32::from(byte))
                })
                .map_err(|_| format!("`llvm-mc` left bytes to be filled in: [{bytes}]"))
        })
        .collect::<Result<_, _>>()?;
    if words.len() != lines.len() {
        return Err(format!(
            "{} instructions of {} lines",
            words.len(),
            lines.len()
        ));
    }
    Ok(words)
}

/// An assembler that shares nothing with the SLEIGH tables writes the same
/// word for the text of every checked tuple.
#[test]
#[ignore = "needs llvm-mc: FISSION_LLVM_MC, or on PATH"]
fn the_second_assembler_agrees() {
    let llvm_mc =
        std::env::var_os("FISSION_LLVM_MC").map_or_else(|| PathBuf::from("llvm-mc"), PathBuf::from);
    let mut wrong = Vec::new();
    for target in TARGETS {
        let frontend = RuntimeSleighFrontend::new_uncached(target.language).expect("the spec");
        let tracer = ConstructorTracer::new(&frontend).expect("a tracer");
        let mut lines = Vec::new();
        let mut expected = Vec::new();
        for (form, template) in target.forms.iter().zip(target.templates) {
            for operands in tuples(form, 256) {
                let word = template
                    .encode(&operands, PROOF_ADDRESS)
                    .unwrap_or_else(|error| panic!("{} {operands:?}: {error}", form.name));
                match assembly(&tracer, form, &operands, word) {
                    Ok(line) => {
                        lines.push(line);
                        expected.push(word);
                    }
                    Err(error) => wrong.push(format!("{} {operands:?}: {error}", form.name)),
                }
            }
        }
        match assemble(&llvm_mc, target.assembler, &lines) {
            Ok(words) => {
                let differ: Vec<String> = lines
                    .iter()
                    .zip(&expected)
                    .zip(&words)
                    .filter(|((_, expected), found)| expected != found)
                    .map(|((line, expected), found)| {
                        format!("`{line}`: {expected:08x}, llvm-mc {found:08x}")
                    })
                    .collect();
                println!(
                    "{}: {} instructions, {} differ",
                    target.language,
                    lines.len(),
                    differ.len()
                );
                wrong.extend(differ.into_iter().take(20));
            }
            Err(error) => wrong.push(format!("{}: {error}", target.language)),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
