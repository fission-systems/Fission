//! Checks on the generated tables. The generator and the proof are tests of
//! this crate, so that what they check is what is compiled into it.

use std::path::Path;
use std::time::Instant;

use fission_sleigh::instruction_form::{
    Form, Generator, InstructionTemplate, Prover, TableHeader, render_table,
};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use super::declared::{A64_FORMS, RV64_FORMS};
use super::tables::{aarch64, riscv64};

struct Target {
    language: &'static str,
    forms: &'static [Form],
    file: &'static str,
    header: &'static TableHeader,
    templates: &'static [InstructionTemplate],
}

const TARGETS: [Target; 2] = [
    Target {
        language: "AARCH64:LE:64:v8A",
        forms: A64_FORMS,
        file: "aarch64.rs",
        header: &aarch64::HEADER,
        templates: aarch64::TEMPLATES,
    },
    Target {
        language: "RISCV:LE:64:default",
        forms: RV64_FORMS,
        file: "riscv64.rs",
        header: &riscv64::HEADER,
        templates: riscv64::TEMPLATES,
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
