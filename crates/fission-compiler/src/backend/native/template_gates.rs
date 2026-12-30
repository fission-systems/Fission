//! Checks on the generated tables. The generator is a test of this crate, so
//! that what it checks is what is compiled into it.

use std::path::Path;

use fission_sleigh::instruction_form::{
    Form, Generator, InstructionTemplate, TableHeader, render_table,
};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use super::declared::{A64_FORMS, RV64_FORMS};

const TARGETS: [(&str, &[Form], &str); 2] = [
    ("AARCH64:LE:64:v8A", A64_FORMS, "aarch64.rs"),
    ("RISCV:LE:64:default", RV64_FORMS, "riscv64.rs"),
];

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
    for (language, forms, file) in TARGETS {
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
