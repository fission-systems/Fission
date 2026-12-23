//! Instructions of the ISAs no CI runner executes, on QEMU against Fission's
//! lift and interpreter.
//!
//! # Why
//!
//! `native_differential` holds the x86-64 and AArch64 specs against real
//! CPUs. The other specs had no such check: the decode differential compares
//! lengths and mnemonics, and a LoongArch `fmadd` that added a register
//! *number* decodes correctly. QEMU does not read SLEIGH either, so where the
//! two differ, one of them is wrong.
//!
//! # Who is right
//!
//! The architecture manual, not QEMU. A difference is a question; the answer
//! goes into `baseline.txt` as a verdict with the manual section it rests on
//! (`baseline.rs`), or the spec is fixed and there is no line.
//!
//! # How
//!
//! `cases/<isa>.txt` lists instructions as assembly text. llvm-mc assembles
//! one guest program with a slot per case: load the inputs from a state
//! record (`state.rs`), run the case, store the results in the record, and
//! loop over the case's records. QEMU runs the whole program and writes the
//! records out. Fission's emulator runs the same bytes slot by slot, so one
//! that fails does not hide the next. The results are then compared field by
//! field.
//!
//! The loads and stores around a case go through the lift under test too. A
//! defect there differs in every case, which cannot be missed.
//!
//! # Running
//!
//! ```bash
//! FISSION_LLVM_MC=/usr/bin/llvm-mc FISSION_QEMU_DIR=/usr/bin \
//!   cargo nextest run -p fission-emulator --test integration --run-ignored only \
//!   -E 'test(/^qemu_differential::/)' --no-capture
//! ```
//!
//! Knobs: `FISSION_QEMU_DIFF_STATES` (records per case, default 1500, or a
//! quarter where a record is four times as long; at most 2047),
//! `FISSION_QEMU_DIFF_SEED`, and `FISSION_QEMU_DIFF_ALL`, which prints every
//! differing state instead of one per case.

mod baseline;
mod elf;
mod isa;
#[allow(dead_code)] // `new` and `fill` serve the native differential
#[path = "../../native_differential/rng.rs"]
mod rng;
mod state;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use elf::{CODE_BASE, DATA_BASE};
use isa::Isa;
use rng::Rng;
use state::Options;

const DEFAULT_STATES: u64 = 1500;
/// The loop counters are loaded with one immediate instruction.
const MAX_STATES: u64 = 2047;
const DEFAULT_SEED: u64 = 0x5eed_de0c_0de0_0001;
/// Bytes of code per case, and where in them the loop tail starts.
const SLOT: usize = 512;
const TAIL: usize = 448;

struct Case {
    index: usize,
    name: String,
    options: Options,
    asm: String,
}

fn parse_options<'a>(words: impl Iterator<Item = &'a str>) -> Result<Options, String> {
    let mut options = Options::default();
    for word in words {
        match word {
            "single" => options.single = true,
            "word" => options.word = true,
            "divisor" => options.divisor = true,
            "in-range" => options.in_range = true,
            "float-in-integer" => options.float_in_integer = true,
            "vector" => options.vector = true,
            "double" => options.double = true,
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    Ok(options)
}

/// `<name> [option ...]: <instruction>; <instruction>...`
fn parse_cases(text: &str) -> Result<Vec<Case>, String> {
    let mut names = BTreeSet::new();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .enumerate()
        .map(|(index, line)| {
            let (head, asm) = line
                .split_once(": ")
                .ok_or(format!("no `: ` in `{line}`"))?;
            let mut words = head.split_whitespace();
            let name = words.next().ok_or(format!("no name in `{line}`"))?;
            let options = parse_options(words).map_err(|e| format!("{e} in `{line}`"))?;
            if !names.insert(name.to_string()) {
                return Err(format!("`{name}` is listed twice"));
            }
            Ok(Case {
                index,
                name: name.to_string(),
                options,
                asm: asm.to_string(),
            })
        })
        .collect()
}

/// The guest program: slot 0 enters, slot `i + 1` runs case `i`, the last exits.
fn program(isa: &Isa, cases: &[Case], states: u64, bytes: usize) -> String {
    let count = isa.count.replace("{states}", &states.to_string());
    let exit = isa.exit.replace("{len64k}", &(bytes >> 16).to_string());
    let jump = |label: String| isa.jump.replace("{label}", &label);
    let mut out = format!(
        "{}\n{}\n{}\n",
        isa.directives,
        isa.enter,
        jump("case0".into())
    );
    for (i, case) in cases.iter().enumerate() {
        let slot = (i + 1) * SLOT;
        let (vector_load, vector_save) = isa.vectors.filter(|_| case.options.vector).unzip();
        let next = isa.next.replace("{label}", &format!("body{i}"));
        out += &format!(
            ".org {slot}\ncase{i}:\n{count}\nbody{i}:\n{}\n{}\n{}\n{}\n{}\n{}\n.org {}\ntail{i}:\n{next}\n{}\n",
            isa.load,
            vector_load.unwrap_or_default(),
            case.asm,
            vector_save.unwrap_or_default(),
            isa.save,
            jump(format!("tail{i}")),
            slot + TAIL,
            jump(format!("case{}", i + 1)),
        );
    }
    out += &format!(
        ".org {}\ncase{}:\n{exit}\n",
        (cases.len() + 1) * SLOT,
        cases.len()
    );
    out.replace(';', "\n")
}

fn run_tool(command: &mut Command) -> Vec<u8> {
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// The external programs: llvm-mc, and the directory of the static QEMUs.
struct Tools {
    llvm_mc: PathBuf,
    qemu_dir: PathBuf,
}

impl Tools {
    fn assemble(&self, isa: &Isa, scratch: &Path, source: &str) -> Vec<u8> {
        let input = scratch.join("program.s");
        std::fs::write(&input, source).expect("write the program");
        let object = run_tool(
            Command::new(&self.llvm_mc)
                .arg(format!("-triple={}", isa.triple))
                .arg(format!("-mattr={}", isa.attributes))
                .args(["-filetype=obj", "-o", "-"])
                .arg(&input),
        );
        elf::text_section(&object, isa.big_endian).unwrap_or_else(|e| panic!("{}: {e}", isa.name))
    }

    fn run_qemu(&self, isa: &Isa, scratch: &Path, executable: &[u8]) -> Vec<u8> {
        let image = scratch.join("program.elf");
        std::fs::write(&image, executable).expect("write the executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        let mut command = Command::new(self.qemu_dir.join(format!("qemu-{}-static", isa.qemu)));
        if !isa.cpu.is_empty() {
            command.args(["-cpu", isa.cpu]);
        }
        run_tool(command.arg(&image))
    }

    /// The code assembled from `source`, and the records as it leaves them on
    /// QEMU.
    fn run(&self, isa: &Isa, source: &str, inputs: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let name = format!("fission-qemu-diff-{}-{}", isa.name, std::process::id());
        let scratch = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&scratch).expect("scratch dir");
        let text = self.assemble(isa, &scratch, source);
        let out = self.run_qemu(isa, &scratch, &elf::executable(isa, &text, inputs));
        std::fs::remove_dir_all(&scratch).expect("remove the scratch dir");
        assert_eq!(
            out.len(),
            inputs.len(),
            "{}: QEMU's output is short",
            isa.name
        );
        (text, out)
    }
}

/// Fission's emulator over the same program.
struct Machine<'a> {
    isa: &'a Isa,
    emu: Emulator,
    ram: u64,
}

impl<'a> Machine<'a> {
    fn new(isa: &'a Isa, text: &[u8]) -> Self {
        let binary = raw_binary(isa, text);
        let load_spec = binary.load_spec().expect("raw load spec").clone();
        assert_eq!(load_spec.pair.language_id.as_str(), isa.language);
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .expect("frontends")
            .into_iter()
            .next()
            .expect("a frontend");
        let arch = ArchInfo::from_language_id(isa.language, Some(&binary)).expect("ArchInfo");
        let env = Box::new(BareMetalEnv::new());
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, env).expect("emulator");
        let ram = emu.state.ram_space();
        let pages = |len: usize| (len as u64).next_multiple_of(0x1000);
        let map = &mut emu.state.page_map;
        map.map_region(CODE_BASE, pages(text.len()), prot::RWX, true);
        map.map_region(DATA_BASE, 0x1000, prot::RW, true);
        emu.state.write_space(ram, CODE_BASE, text).unwrap();
        Self { isa, emu, ram }
    }

    /// Run case `index` once, over `record`, at the address QEMU's first
    /// record has.
    fn run(&mut self, index: usize, record: &mut [u8]) -> Result<(), String> {
        let emu = &mut self.emu;
        emu.state.write_space(self.ram, DATA_BASE, record).unwrap();
        emu.write_register_u64(self.isa.record_register, DATA_BASE)
            .map_err(|e| format!("{e:#}"))?;
        emu.pc = CODE_BASE + ((index + 1) * SLOT) as u64;
        let end = emu.pc + TAIL as u64;
        let outcome = emu.run_until_pc(end).map_err(|e| format!("{e:#}"))?;
        if emu.pc != end {
            return Err(format!("stopped at {:#x}: {outcome:?}", emu.pc));
        }
        let result = emu
            .state
            .read_space(self.ram, DATA_BASE, self.isa.record)
            .map_err(|e| format!("{e:#}"))?;
        record.copy_from_slice(&result);
        Ok(())
    }
}

fn raw_binary(isa: &Isa, text: &[u8]) -> LoadedBinary {
    LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(text.to_vec()))
        .format("raw")
        .is_64bit(isa.word_bytes == 8)
        .image_base(CODE_BASE)
        .entry_point(CODE_BASE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE_BASE,
            virtual_size: text.len() as u64,
            file_offset: 0,
            file_size: text.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(isa.language)
        .build()
        .expect("build raw binary")
}

fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) if !text.trim().is_empty() => {
            let text = text.trim();
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            };
            parsed.unwrap_or_else(|e| panic!("{name}={text}: {e}"))
        }
        _ => default,
    }
}

/// The tools `isa` needs, if they are here.
fn tools(isa: &Isa) -> Option<Tools> {
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let found = var("FISSION_LLVM_MC").zip(var("FISSION_QEMU_DIR"));
    let qemu = format!("qemu-{}-static", isa.qemu);
    let usable = found
        .map(|(llvm_mc, qemu_dir)| Tools { llvm_mc, qemu_dir })
        .filter(|t| t.llvm_mc.is_file() && t.qemu_dir.join(&qemu).is_file());
    if usable.is_none() {
        fission_core::test_inputs::absent(&format!(
            "llvm-mc and {qemu} (set FISSION_LLVM_MC and FISSION_QEMU_DIR)"
        ));
    }
    usable
}

/// One case's comparison: how many states differed, in which fields.
#[derive(Default)]
struct Finding {
    states: usize,
    refused: usize,
    fields: BTreeSet<String>,
    example: String,
}

impl Finding {
    fn refuse(&mut self, error: String) {
        if self.example.is_empty() {
            self.example = error.replace('\n', " ");
        }
        self.refused += 1;
    }

    /// The differences of one state, each a field and both sides' values.
    fn add(&mut self, name: &str, input: &str, found: Vec<(String, String)>) {
        let Some((field, values)) = found.first() else {
            return;
        };
        if self.states == 0 {
            self.example = format!("{field}: {values} | {input}");
        }
        if std::env::var_os("FISSION_QEMU_DIFF_ALL").is_some() {
            for (field, values) in &found {
                println!("DIFF {name} {field}: {values} | {input}");
            }
        }
        self.states += 1;
        self.fields
            .extend(found.into_iter().map(|(field, _)| field));
    }
}

/// An error in which Fission says it does not model something: an instruction
/// the spec does not have, a user operation without a handler, a NaN rule
/// nobody has read in the manual yet. That is an unknown, not a wrong result.
fn is_refusal(error: &str) -> bool {
    [
        "DecodeNoMatch",
        "unanswered userop",
        "has not been checked against its manual",
    ]
    .iter()
    .any(|text| error.contains(text))
}

fn compare(isa: &Isa) {
    let Some(tools) = tools(isa) else {
        return;
    };
    let states = env_u64(
        "FISSION_QEMU_DIFF_STATES",
        DEFAULT_STATES * 256 / isa.record as u64,
    );
    assert!(
        (1..=MAX_STATES).contains(&states),
        "FISSION_QEMU_DIFF_STATES={states}"
    );
    let seed = env_u64("FISSION_QEMU_DIFF_SEED", DEFAULT_SEED);
    let cases = parse_cases(isa.cases).unwrap_or_else(|e| panic!("cases/{}.txt: {e}", isa.name));
    let entries = baseline::parse(include_str!("baseline.txt")).unwrap();

    let mut inputs = Vec::new();
    for case in &cases {
        inputs.extend((0..states).flat_map(|i| {
            let mut rng = Rng::for_case(seed, &case.name, i);
            state::record(isa, case.options, &mut rng)
        }));
    }
    // The guest passes write() a length it loads with one instruction.
    inputs.resize(inputs.len().next_multiple_of(0x1_0000), 0);
    let source = program(isa, &cases, states, inputs.len());
    let (text, qemu) = tools.run(isa, &source, &inputs);

    let mut machine = Machine::new(isa, &text);
    let per_case = states as usize * isa.record;
    let sides = inputs.chunks(per_case).zip(qemu.chunks(per_case));
    let findings: Vec<(&str, Finding)> = cases
        .iter()
        .zip(sides)
        .map(|(case, (inputs, qemu))| {
            let finding = compare_case(&mut machine, case, inputs, qemu);
            (case.name.as_str(), finding)
        })
        .collect();
    report(isa, states, &findings);

    let differing: Vec<_> = findings
        .into_iter()
        .filter(|(_, finding)| !finding.fields.is_empty())
        .map(|(name, finding)| (name.to_string(), finding.fields))
        .collect();
    if let Err(problems) = baseline::check(&entries, isa.name, &differing) {
        panic!(
            "QEMU differential failed; look each new difference up in the manual, then fix the \
             spec or add a baseline line with the verdict:\n  {}",
            problems.join("\n  ")
        );
    }
}

/// Run one case's records in Fission and hold them against QEMU's.
fn compare_case(machine: &mut Machine, case: &Case, inputs: &[u8], qemu: &[u8]) -> Finding {
    let isa = machine.isa;
    let name = format!("{} {}", isa.name, case.name);
    let mut finding = Finding::default();
    for (input, qemu) in inputs.chunks(isa.record).zip(qemu.chunks(isa.record)) {
        let mut record = input.to_vec();
        let found = match machine.run(case.index, &mut record) {
            Ok(()) => state::differences(isa, case.options, qemu, &record)
                .into_iter()
                .map(|(field, q, f)| (field, format!("qemu {q:#x} fission {f:#x}")))
                .collect(),
            Err(e) if is_refusal(&e) => {
                finding.refuse(e);
                continue;
            }
            Err(e) => vec![("error".to_string(), e.replace('\n', " "))],
        };
        finding.add(&name, &state::describe(isa, input), found);
    }
    // A case that is refused in every state checks nothing, so it needs a
    // baseline line like a wrong result does.
    if finding.refused == inputs.len() / isa.record {
        finding.states = finding.refused;
        finding.fields.insert("refused".into());
    }
    finding
}

fn report(isa: &Isa, states: u64, findings: &[(&str, Finding)]) {
    let differing = || findings.iter().filter(|(_, f)| !f.fields.is_empty());
    println!(
        "SUMMARY isa={} cases={} states={} refused states={} differing cases={}",
        isa.name,
        findings.len(),
        findings.len() as u64 * states,
        findings.iter().map(|(_, f)| f.refused).sum::<usize>(),
        differing().count()
    );
    for (name, finding) in differing() {
        let fields: Vec<&str> = finding.fields.iter().map(String::as_str).collect();
        println!(
            "   {} {name} {} in {}/{states} states\n     {}",
            isa.name,
            fields.join(","),
            finding.states,
            finding.example
        );
    }
}

#[test]
#[ignore = "needs llvm-mc and qemu-riscv64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn riscv64() {
    compare(&isa::RISCV64);
}

#[test]
#[ignore = "needs llvm-mc and qemu-loongarch64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn loongarch64() {
    compare(&isa::LOONGARCH64);
}

#[test]
#[ignore = "needs llvm-mc and qemu-loongarch64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn loongarch64_lsx() {
    compare(&isa::LOONGARCH64_LSX);
}

#[test]
#[ignore = "needs llvm-mc and qemu-loongarch64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn loongarch64_lasx() {
    compare(&isa::LOONGARCH64_LASX);
}

#[test]
#[ignore = "needs llvm-mc and qemu-s390x-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn s390x() {
    compare(&isa::S390X);
}

#[test]
#[ignore = "needs llvm-mc and qemu-s390x-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn s390x_vx() {
    compare(&isa::S390X_VX);
}

#[test]
#[ignore = "needs llvm-mc and qemu-ppc64le-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn ppc64le() {
    compare(&isa::PPC64LE);
}

#[test]
#[ignore = "needs llvm-mc and qemu-ppc64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn ppc64() {
    compare(&isa::PPC64);
}

#[test]
#[ignore = "needs llvm-mc and qemu-mips64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn mips64() {
    compare(&isa::MIPS64);
}

#[test]
#[ignore = "needs llvm-mc and qemu-sparc64-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn sparc64() {
    compare(&isa::SPARC64);
}

#[test]
#[ignore = "needs llvm-mc and qemu-hexagon-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn hexagon() {
    compare(&isa::HEXAGON);
}

#[test]
#[ignore = "needs llvm-mc and qemu-hexagon-static (FISSION_LLVM_MC, FISSION_QEMU_DIR)"]
fn hexagon_hvx() {
    compare(&isa::HEXAGON_HVX);
}

#[test]
fn every_case_file_parses() {
    for isa in isa::ALL {
        let cases = parse_cases(isa.cases).unwrap_or_else(|e| panic!("{}: {e}", isa.name));
        assert!(cases.len() > 50, "{}: {} cases", isa.name, cases.len());
        let vector = cases.iter().find(|c| c.options.vector);
        assert!(
            vector.is_none() || isa.vectors.is_some() || isa.record > 256,
            "{}",
            isa.name
        );
    }
    assert!(parse_cases("a: nop\na: nop").is_err());
    assert!(parse_cases("a sngle: nop").is_err());
}

/// A baseline line whose case was renamed or removed would only be noticed
/// where QEMU runs.
#[test]
fn every_baseline_line_names_a_case() {
    for entry in baseline::parse(include_str!("baseline.txt")).unwrap() {
        let isa = isa::ALL.iter().find(|i| i.name == entry.isa);
        let isa = isa.unwrap_or_else(|| panic!("baseline.txt:{}: unknown ISA", entry.line));
        let prefix = entry.case.trim_end_matches('*');
        let cases = parse_cases(isa.cases).unwrap();
        assert!(
            cases.iter().any(|c| c.name.starts_with(prefix)),
            "baseline.txt:{}: no case `{}`",
            entry.line,
            entry.case
        );
    }
}
