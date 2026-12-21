//! `cargo xtask semantic-fuzz`: end-to-end semantic differential testing of
//! the decompiler with Csmith programs (ADR 0026, docs/SEMANTIC_FUZZ.md).
//!
//! A Csmith program is compiled and run; its generated functions are
//! decompiled, the decompiled C is recompiled in their place, and the result
//! is run and compared with the original. Every case is named by its recipe
//! (`<profile>-<seed>-<compiler>-<opt>-<arch>-<stripped|unstripped>`), so a
//! case id alone rebuilds it: `cargo xtask semantic-fuzz reproduce --case ID`.
//!
//! This is an external harness beside `fission_cli verify`, not part of it:
//! its verdicts are never merged with the verifier's, and its native
//! execution happens only inside the sandbox (`sandbox.rs`).

mod case;
mod corpus;
mod csource;
mod mutate;
mod pipeline;
pub(crate) mod process;
mod report;
mod sandbox;
mod tools;

use crate::json::{self, Json};
use case::{Arch, CaseSpec, Compiler, Opt, Profile, Verdict};
use pipeline::{CaseResult, Settings, Source};
use sandbox::{Limits, Sandbox};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tools::{Provenance, Tools};

pub const USAGE: &str = "\
semantic-fuzz:
Generates C programs with Csmith, decompiles their functions with fission_cli,
recompiles the decompiled C in their place and compares the two programs'
behavior (stdout and exit status), each run in a bubblewrap sandbox. Linux
only. See docs/SEMANTIC_FUZZ.md and ADR 0026.

  cargo xtask semantic-fuzz run [--cases N] [--seed S] [--profile P]
        [--compiler gcc,clang] [--opt O0,O1,O2,O3,Os] [--arch x86_64,aarch64]
        [--stripped | --unstripped | --both] [--jobs N]
        [--keep-equivalent] [--max-retained N] [--max-retained-per-signature N]
        [--max-disk-mb N]
  cargo xtask semantic-fuzz reproduce --case ID [--minimized]
  cargo xtask semantic-fuzz minimize --case ID [--minimize-timeout-s N]
  cargo xtask semantic-fuzz report [--run DIR]
  cargo xtask semantic-fuzz self-test [--cases N] [--seed S] [--mutants K]
        [--compiler gcc|clang] [--opt O2]
  cargo xtask semantic-fuzz corpus [--corpus DIR]
  cargo xtask semantic-fuzz corpus-add --case ID --name NAME [--note TEXT]
        [--source FILE | --program NAME] [--corpus DIR]

Options for every command:
  --out DIR              results (default target/semantic-fuzz)
  --fission PATH         fission_cli to test (default $FISSION_CLI, else
                         target/release/fission_cli)
  --timeout-s N          wall limit per execution (default 10)
  --mem-mb N             address-space limit per execution (default 512)
  --recompile-opt O      level the decompiled C is recompiled at (default O0)
  --no-localize          skip per-function substitution on a difference
  --verify               also run `fission_cli verify --tier ground-truth` on
                         the functions a difference is localized to
  --strict-tools         fail when a tool version differs from
                         xtask/semantic-fuzz-tools.lock

`run` expands every seed across the matrix (--compiler x --opt x --arch x
stripping); the default matrix is gcc, O0, the host architecture, unstripped,
profile scalar. A run never reports success for a case it could not test:
Unsupported, Timeout, InvalidTestCase and InfrastructureFailure are counted
apart from Equivalent. Exit status is 1 when any case shows a behavioral
difference (SemanticMismatch, ReconstructedExecutionFailure, Timeout) or an
infrastructure failure.

`corpus` replays the regression corpus (xtask/semantic-fuzz-corpus): an
entry that expects Equivalent and now gives anything else, or an
infrastructure failure, exits 1; a known defect that now passes or fails
differently is printed but does not. `corpus-add` adds a case's
minimized.c (or --source FILE, or --program NAME already in the corpus,
replayed under another case's build) with the verdict it gives now.";

/// Options shared by every command.
#[derive(Clone, Debug)]
struct Common {
    out: PathBuf,
    fission: Option<PathBuf>,
    timeout: Duration,
    mem_mb: u64,
    recompile_opt: Opt,
    localize: bool,
    verify: bool,
    strict_tools: bool,
}

#[derive(Clone, Debug)]
struct RunOptions {
    cases: u64,
    seed: u64,
    profile: Profile,
    compilers: Vec<Compiler>,
    opts: Vec<Opt>,
    arches: Vec<Arch>,
    stripping: Vec<bool>,
    jobs: usize,
    keep_equivalent: bool,
    max_retained: usize,
    max_retained_per_signature: usize,
    max_disk_mb: u64,
}

#[derive(Clone, Debug)]
enum Command {
    Run(RunOptions),
    Reproduce {
        case: CaseSpec,
        minimized: bool,
    },
    Minimize {
        case: CaseSpec,
        timeout: Duration,
        jobs: usize,
    },
    Report {
        run: Option<PathBuf>,
    },
    SelfTest {
        cases: u64,
        seed: u64,
        mutants: usize,
        jobs: usize,
        compiler: Compiler,
        opt: Opt,
    },
    Corpus {
        dir: PathBuf,
    },
    CorpusAdd {
        dir: PathBuf,
        case: CaseSpec,
        name: String,
        note: String,
        source: Option<PathBuf>,
        program: Option<String>,
    },
    /// The C-Reduce predicate (`minimize` writes the script that calls it).
    Interesting {
        case: CaseSpec,
        expect: Verdict,
        stage: String,
        source: PathBuf,
    },
}

#[derive(Clone, Debug)]
pub struct Options {
    common: Common,
    command: Command,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn corpus_dir(value: Option<String>) -> PathBuf {
    value.map_or_else(|| repo_root().join(corpus::DIR), PathBuf::from)
}

fn list<T>(value: &str, parse: impl Fn(&str) -> Option<T>, what: &str) -> Result<Vec<T>, String> {
    value
        .split(',')
        .map(|item| parse(item.trim()).ok_or_else(|| format!("unknown {what} `{item}`")))
        .collect()
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let Some(command) = args.first() else {
            return Err(
                "semantic-fuzz needs a command: run, reproduce, minimize, report, self-test, corpus or corpus-add"
                    .into(),
            );
        };
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        let mut flags: Vec<String> = Vec::new();
        let takes_value = |name: &str| {
            !matches!(
                name,
                "--keep-equivalent"
                    | "--no-localize"
                    | "--verify"
                    | "--strict-tools"
                    | "--stripped"
                    | "--unstripped"
                    | "--both"
                    | "--minimized"
            )
        };
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            if !arg.starts_with("--") {
                return Err(format!("unexpected argument `{arg}`"));
            }
            if takes_value(arg) {
                let value = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
                values.insert(arg.clone(), value.clone());
            } else {
                flags.push(arg.clone());
            }
        }
        let flag = |name: &str| flags.iter().any(|f| f == name);
        let mut take = |name: &str| values.remove(name);
        let number = |value: Option<String>, name: &str, default: u64| -> Result<u64, String> {
            value.map_or(Ok(default), |v| {
                v.parse()
                    .map_err(|_| format!("{name} needs a number, not `{v}`"))
            })
        };

        let common = Common {
            // Absolute: the compilers, the linker and bubblewrap each run in
            // a directory of their own.
            out: match take("--out") {
                Some(v) => std::path::absolute(&v).map_err(|e| format!("--out {v}: {e}"))?,
                None => repo_root().join("target/semantic-fuzz"),
            },
            fission: take("--fission").map(PathBuf::from),
            timeout: Duration::from_secs(number(take("--timeout-s"), "--timeout-s", 10)?),
            mem_mb: number(take("--mem-mb"), "--mem-mb", 512)?,
            recompile_opt: match take("--recompile-opt") {
                Some(v) => {
                    Opt::parse(&v).ok_or_else(|| format!("unknown optimization level `{v}`"))?
                }
                None => Opt::O0,
            },
            localize: !flag("--no-localize"),
            verify: flag("--verify"),
            strict_tools: flag("--strict-tools"),
        };
        let default_jobs = thread::available_parallelism().map_or(2, |n| n.get().min(8));
        let jobs = number(take("--jobs"), "--jobs", default_jobs as u64)?.max(1) as usize;
        let case = |value: Option<String>| -> Result<CaseSpec, String> {
            CaseSpec::parse(&value.ok_or("--case ID is required")?)
        };
        let command = match command.as_str() {
            "run" => {
                let stripping = match (flag("--stripped"), flag("--unstripped"), flag("--both")) {
                    (_, _, true) | (true, true, _) => vec![false, true],
                    (true, false, false) => vec![true],
                    _ => vec![false],
                };
                Command::Run(RunOptions {
                    cases: number(take("--cases"), "--cases", 100)?,
                    seed: number(take("--seed"), "--seed", 42)?,
                    profile: match take("--profile") {
                        Some(v) => {
                            Profile::parse(&v).ok_or_else(|| format!("unknown profile `{v}`"))?
                        }
                        None => Profile::Scalar,
                    },
                    compilers: list(
                        &take("--compiler").unwrap_or_else(|| "gcc".into()),
                        Compiler::parse,
                        "compiler",
                    )?,
                    opts: list(
                        &take("--opt").unwrap_or_else(|| "O0".into()),
                        Opt::parse,
                        "optimization level",
                    )?,
                    arches: match take("--arch") {
                        Some(v) => list(&v, Arch::parse, "architecture")?,
                        None => vec![Arch::host().unwrap_or(Arch::X86_64)],
                    },
                    stripping,
                    jobs,
                    keep_equivalent: flag("--keep-equivalent"),
                    max_retained: number(take("--max-retained"), "--max-retained", 200)? as usize,
                    max_retained_per_signature: number(
                        take("--max-retained-per-signature"),
                        "--max-retained-per-signature",
                        3,
                    )? as usize,
                    max_disk_mb: number(take("--max-disk-mb"), "--max-disk-mb", 2048)?,
                })
            }
            "reproduce" => Command::Reproduce {
                case: case(take("--case"))?,
                minimized: flag("--minimized"),
            },
            "minimize" => Command::Minimize {
                case: case(take("--case"))?,
                timeout: Duration::from_secs(number(
                    take("--minimize-timeout-s"),
                    "--minimize-timeout-s",
                    3600,
                )?),
                jobs,
            },
            "report" => Command::Report {
                run: take("--run").map(PathBuf::from),
            },
            "self-test" => Command::SelfTest {
                cases: number(take("--cases"), "--cases", 20)?,
                seed: number(take("--seed"), "--seed", 42)?,
                mutants: number(take("--mutants"), "--mutants", 3)? as usize,
                jobs,
                compiler: match take("--compiler") {
                    Some(v) => {
                        Compiler::parse(&v).ok_or_else(|| format!("unknown compiler `{v}`"))?
                    }
                    None => Compiler::Gcc,
                },
                opt: match take("--opt") {
                    Some(v) => {
                        Opt::parse(&v).ok_or_else(|| format!("unknown optimization level `{v}`"))?
                    }
                    None => Opt::O2,
                },
            },
            "corpus" => Command::Corpus {
                dir: corpus_dir(take("--corpus")),
            },
            "corpus-add" => Command::CorpusAdd {
                dir: corpus_dir(take("--corpus")),
                case: case(take("--case"))?,
                name: take("--name").ok_or("--name NAME is required")?,
                note: take("--note").unwrap_or_default(),
                source: take("--source").map(PathBuf::from),
                program: take("--program"),
            },
            "interesting" => Command::Interesting {
                case: case(take("--case"))?,
                expect: {
                    let v = take("--expect").ok_or("--expect VERDICT is required")?;
                    Verdict::parse(&v).ok_or_else(|| format!("unknown verdict `{v}`"))?
                },
                stage: take("--stage").unwrap_or_default(),
                source: PathBuf::from(take("--source").ok_or("--source FILE is required")?),
            },
            other => return Err(format!("unknown semantic-fuzz command `{other}`")),
        };
        if let Some(unused) = values.keys().next() {
            return Err(format!(
                "{unused} does not apply to `{command}`",
                command = args[0]
            ));
        }
        Ok(Options { common, command })
    }
}

pub fn run(options: &Options) -> ExitCode {
    let result = match &options.command {
        Command::Run(run) => campaign(&options.common, run),
        Command::Reproduce { case, minimized } => reproduce(&options.common, *case, *minimized),
        Command::Minimize {
            case,
            timeout,
            jobs,
        } => minimize(&options.common, *case, *timeout, *jobs),
        Command::Report { run } => report_command(&options.common, run.as_deref()),
        Command::SelfTest {
            cases,
            seed,
            mutants,
            jobs,
            compiler,
            opt,
        } => self_test(
            &options.common,
            *cases,
            *seed,
            *mutants,
            *jobs,
            *compiler,
            *opt,
        ),
        Command::Corpus { dir } => corpus_check(&options.common, dir),
        Command::CorpusAdd {
            dir,
            case,
            name,
            note,
            source,
            program,
        } => corpus_add(
            &options.common,
            dir,
            *case,
            name,
            note,
            source.as_deref(),
            program.as_deref(),
        ),
        Command::Interesting {
            case,
            expect,
            stage,
            source,
        } => interesting(&options.common, *case, *expect, stage, source),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("semantic-fuzz: {message}");
            ExitCode::from(2)
        }
    }
}

/// Finds the tools, checks them against the lock, and builds the sandbox.
/// Finds the tools and builds the sandbox (no provenance: the C-Reduce
/// predicate calls this thousands of times).
fn base_settings(common: &Common) -> Result<Settings, String> {
    let fission = match &common.fission {
        Some(path) => path.clone(),
        None => std::env::var_os("FISSION_CLI")
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root().join("target/release/fission_cli")),
    };
    if !fission.is_file() {
        return Err(format!(
            "no fission_cli at {} (build it with `cargo build --release -p fission-cli`, or pass --fission)",
            fission.display()
        ));
    }
    let tools = Tools::locate(&fission.canonicalize().unwrap_or(fission))?;
    let limits = Limits {
        wall: common.timeout,
        // A backstop above the wall limit: the wall limit decides a timeout.
        cpu_seconds: common.timeout.as_secs() + 2,
        address_space_mb: common.mem_mb,
        ..Limits::default()
    };
    let sandbox = Sandbox::new(limits)?;
    Ok(Settings {
        tools,
        sandbox: Some(sandbox),
        recompile_opt: common.recompile_opt,
        localize: common.localize,
        internal_verify: common.verify,
        tool_timeout: Duration::from_secs(120),
        decompile_timeout: Duration::from_secs(60),
    })
}

/// [`base_settings`] plus the provenance of the run, checked against the lock.
fn settings(common: &Common) -> Result<(Settings, Provenance), String> {
    let settings = base_settings(common)?;
    let bwrap = settings.sandbox.as_ref().map(Sandbox::bwrap_path);
    let provenance = Provenance::collect(&repo_root(), &settings.tools, bwrap);
    for mismatch in &provenance.lock_mismatches {
        eprintln!(
            "semantic-fuzz: tool version differs from {}: {mismatch}",
            tools::LOCK_FILE
        );
    }
    if common.strict_tools && !provenance.lock_mismatches.is_empty() {
        return Err("tool versions differ from the lock (--strict-tools)".into());
    }
    Ok((settings, provenance))
}

fn settings_json(settings: &Settings) -> Json {
    pipeline::reconstruction_json(settings)
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

fn dir_size(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => dir_size(&entry.path()),
            _ => entry.metadata().map_or(0, |m| m.len()),
        })
        .sum()
}

/// The command that rebuilds one case from nothing but its id.
pub fn reproduce_command(id: &str) -> String {
    format!("cargo xtask semantic-fuzz reproduce --case {id}")
}

/// The options besides the case id that can change a verdict, as flags.
/// The `fission_cli` build is the other input (`provenance` records it).
fn verdict_options(common: &Common) -> String {
    format!(
        "--recompile-opt {} --timeout-s {} --mem-mb {}",
        common.recompile_opt.name(),
        common.timeout.as_secs(),
        common.mem_mb
    )
}

const DEFAULT_VERDICT_OPTIONS: &str = "--recompile-opt O0 --timeout-s 10 --mem-mb 512";

/// The reproduce command for a case run under `common`: the id, plus the
/// verdict options when they are not the defaults.
fn reproduce_command_for(id: &str, common: &Common) -> String {
    let options = verdict_options(common);
    if options == DEFAULT_VERDICT_OPTIONS {
        reproduce_command(id)
    } else {
        format!("{} {options}", reproduce_command(id))
    }
}

/// Where a case's files are: the run's `cases/<id>`, or the `repro/<id>`
/// that `reproduce` wrote when the run did not keep the case.
fn case_dir(common: &Common, id: &str) -> PathBuf {
    let kept = common.out.join("cases").join(id);
    let reproduced = common.out.join("repro").join(id);
    if !kept.join("orig.c").is_file() && reproduced.join("case.json").is_file() {
        reproduced
    } else {
        kept
    }
}

/// Runs specs on `jobs` worker threads; `each` sees every result on the
/// calling thread, in completion order.
fn run_all(
    settings: &Settings,
    specs: Vec<CaseSpec>,
    cases_dir: &Path,
    jobs: usize,
    mut each: impl FnMut(CaseResult),
) {
    let queue = Arc::new(Mutex::new(specs.into_iter()));
    let (send, receive) = mpsc::channel();
    let workers: Vec<_> = (0..jobs)
        .map(|_| {
            let queue = Arc::clone(&queue);
            let send = send.clone();
            let settings = settings.clone();
            let cases_dir = cases_dir.to_path_buf();
            thread::spawn(move || {
                loop {
                    let next = queue.lock().ok().and_then(|mut q| q.next());
                    let Some(spec) = next else { break };
                    let result = pipeline::run_case(
                        &settings,
                        spec,
                        &cases_dir.join(spec.id()),
                        &Source::Generate,
                    );
                    if send.send(result).is_err() {
                        break;
                    }
                }
            })
        })
        .collect();
    drop(send);
    for result in receive {
        each(result);
    }
    for worker in workers {
        let _ = worker.join();
    }
}

fn campaign(common: &Common, options: &RunOptions) -> Result<ExitCode, String> {
    let (settings, provenance) = settings(common)?;
    let mut specs = Vec::new();
    for index in 0..options.cases {
        let seed = case::case_seed(options.seed, index);
        for &compiler in &options.compilers {
            for &opt in &options.opts {
                for &arch in &options.arches {
                    for &stripped in &options.stripping {
                        specs.push(CaseSpec {
                            profile: options.profile,
                            seed,
                            compiler,
                            opt,
                            arch,
                            stripped,
                        });
                    }
                }
            }
        }
    }
    let name = format!(
        "{}-seed{}-n{}-{}",
        options.profile.name(),
        options.seed,
        options.cases,
        unix_seconds()
    );
    let run_dir = common.out.join("runs").join(&name);
    let cases_dir = common.out.join("cases");
    fs::create_dir_all(run_dir.join("records"))
        .map_err(|e| format!("create {}: {e}", run_dir.display()))?;
    fs::create_dir_all(&cases_dir).map_err(|e| format!("create {}: {e}", cases_dir.display()))?;
    write(
        &common.out.join("latest-run"),
        &format!("{}\n", run_dir.display()),
    )?;

    let invocation: Vec<String> = std::env::args().skip(1).collect();
    let header = Json::object()
        .field("command", format!("cargo xtask {}", invocation.join(" ")))
        .field("master_seed", options.seed)
        .field("seeds", options.cases)
        .field("cases", specs.len())
        .field("jobs", options.jobs)
        .field("limits", limits_json(&settings))
        .field("reconstruction", settings_json(&settings))
        .field("provenance", provenance.to_json());
    write(&run_dir.join("run.json"), &header.render())?;

    let total = specs.len();
    eprintln!(
        "semantic-fuzz: {total} cases ({} seeds x {} matrix cells) on {} workers -> {}",
        options.cases,
        total / options.cases.max(1) as usize,
        options.jobs,
        run_dir.display()
    );
    let results_path = run_dir.join("results.tsv");
    let mut results = fs::File::create(&results_path)
        .map_err(|e| format!("create {}: {e}", results_path.display()))?;
    let _ = writeln!(results, "{}", report::TSV_HEADER);
    let reconstruction = settings_json(&settings);
    let mut per_signature: BTreeMap<String, usize> = BTreeMap::new();
    let mut retained = 0usize;
    let mut done = 0usize;
    let mut failure = None;
    let start = Instant::now();
    run_all(&settings, specs, &cases_dir, options.jobs, |result| {
        done += 1;
        let id = result.spec.id();
        let dir = cases_dir.join(&id);
        let record = result
            .to_json(&reconstruction)
            .field("options", verdict_options(common))
            .field("reproduce", reproduce_command_for(&id, common));
        let _ = write(&dir.join("case.json"), &record.render());
        let _ = write(
            &run_dir.join("records").join(format!("{id}.json")),
            &record.render(),
        );
        let keep = if result.verdict == Verdict::Equivalent {
            options.keep_equivalent
        } else {
            let seen = per_signature.entry(result.signature()).or_default();
            *seen += 1;
            // Behavioral differences are kept whatever their signature (one
            // signature can hide several defects); the other caps still hold.
            (*seen <= options.max_retained_per_signature || result.verdict.is_behavioral_defect())
                && retained < options.max_retained
                && dir_size(&cases_dir) / (1024 * 1024) < options.max_disk_mb
        };
        if keep {
            retained += 1;
        } else {
            let _ = fs::remove_dir_all(&dir);
        }
        let _ = writeln!(results, "{}", report::tsv_line(&result, keep));
        if result.verdict.is_behavioral_defect() || result.verdict == Verdict::InfrastructureFailure
        {
            failure.get_or_insert(result.verdict);
        }
        eprintln!(
            "[{done}/{total}] {id}: {}{}",
            result.verdict,
            if result.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", first_line(&result.detail, 140))
            }
        );
    });
    drop(results);
    let summary = report::summarize(&report::read_tsv(&results_path)?, start.elapsed());
    write(&run_dir.join("summary.json"), &summary.to_json().render())?;
    let text = summary.to_text(&run_dir);
    write(&run_dir.join("summary.txt"), &text)?;
    println!("{text}");
    Ok(if failure.is_some() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn first_line(text: &str, limit: usize) -> String {
    text.lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(limit)
        .collect()
}

fn limits_json(settings: &Settings) -> Json {
    let Some(sandbox) = &settings.sandbox else {
        return Json::Null;
    };
    let limits = &sandbox.limits;
    Json::object()
        .field(
            "backend",
            "bubblewrap + prlimit (no network, no host filesystem but /usr read-only)",
        )
        .field("wall_seconds", limits.wall.as_secs())
        .field("cpu_seconds", limits.cpu_seconds)
        .field("address_space_mb", limits.address_space_mb)
        .field("file_size_mb", limits.file_size_mb)
        .field("tmpfs_mb", limits.tmpfs_mb)
        .field("stdout_cap_bytes", limits.output_cap)
}

fn reproduce(common: &Common, spec: CaseSpec, minimized: bool) -> Result<ExitCode, String> {
    let (settings, provenance) = settings(common)?;
    let id = spec.id();
    let recorded_dir = common.out.join("cases").join(&id);
    let recorded = fs::read_to_string(recorded_dir.join("case.json")).ok();
    let source = if minimized {
        let path = case_dir(common, &id).join("minimized.c");
        if !path.is_file() {
            return Err(format!(
                "no {} (run `minimize --case {id}` first)",
                path.display()
            ));
        }
        Source::File(path)
    } else {
        Source::Generate
    };
    let dir = common.out.join("repro").join(if minimized {
        format!("{id}-minimized")
    } else {
        id.clone()
    });
    let result = pipeline::run_case(&settings, spec, &dir, &source);
    let record = result
        .to_json(&settings_json(&settings))
        .field("options", verdict_options(common))
        .field("reproduce", reproduce_command_for(&id, common))
        .field("provenance", provenance.to_json());
    write(&dir.join("case.json"), &record.render())?;
    println!("{id}: {}", result.verdict);
    if !result.detail.is_empty() {
        println!("  {}", result.detail);
    }
    if !result.culprits.is_empty() {
        println!("  localized to: {}", result.culprits.join(", "));
    }
    for (function, verdict) in &result.internal_verify {
        println!("  fission_cli verify (ground truth) {function}: {verdict}");
    }
    println!("  files: {}", dir.display());
    if let Some(text) = recorded {
        let before = json::string_field(&text, "verdict").unwrap_or_default();
        let recorded_options = json::string_field(&text, "options")
            .unwrap_or_else(|| DEFAULT_VERDICT_OPTIONS.to_string());
        if recorded_options != verdict_options(common) {
            println!(
                "  recorded with {recorded_options}, reproduced with {}: pass the recorded options",
                verdict_options(common)
            );
        }
        if !minimized && before != result.verdict.name() {
            println!("  recorded verdict was {before}: the case does not reproduce");
            return Ok(ExitCode::from(1));
        }
    }
    Ok(if result.verdict == Verdict::Equivalent {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// C-Reduce's predicate: is `source` still a valid, UB-free program that
/// fails in the same way?
fn interesting(
    common: &Common,
    spec: CaseSpec,
    expect: Verdict,
    stage: &str,
    source: &Path,
) -> Result<ExitCode, String> {
    let settings = base_settings(common)?;
    let dir = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .join("case");
    let source = source
        .canonicalize()
        .map_err(|e| format!("{}: {e}", source.display()))?;
    // Guard 1: no undefined behavior that a sanitizer sees, and the two
    // compilers agree at -O0 (C-Reduce otherwise "reduces" to UB).
    let reference = match ub_guard(&settings, &source, &dir) {
        Some(output) => output,
        None => return Ok(ExitCode::from(1)),
    };
    let result = pipeline::run_case(&settings, spec, &dir, &Source::File(source));
    let same_stage = stage.is_empty() || result.stage == stage;
    let original_matches =
        result.original.as_ref().map(|b| b.stdout.as_slice()) == Some(reference.as_slice());
    Ok(
        if result.verdict == expect && same_stage && original_matches {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        },
    )
}

/// Compiles `source` with UBSan under gcc and plainly under clang, at -O0,
/// runs both in the sandbox and returns their common stdout, or `None` when
/// either fails or they disagree.
/// Diagnostics that mark a reduced program as undefined or invalid C even
/// where UBSan sees nothing at run time: falling off a non-void function,
/// a call through a declaration without a prototype (which can pass the
/// wrong number of arguments), an ordered comparison of a pointer with an
/// integer, an integer constant with no type, an implicit declaration, a
/// read of an uninitialized variable, a `printf` argument that does not
/// match its format. Every Csmith original passes; C-Reduce's candidates
/// often do not.
pub const STRICT_C_FLAGS: &[&str] = &[
    "-fsyntax-only",
    "-std=c11",
    "-pedantic-errors",
    "-Werror=strict-prototypes",
    "-Werror=return-type",
    "-Werror=implicit-function-declaration",
    "-Werror=implicit-int",
    "-Werror=int-conversion",
    "-Werror=incompatible-pointer-types",
    "-Werror=uninitialized",
    "-Werror=format",
];

/// gcc and clang both accept `source` as strict C11 (the Csmith headers are
/// system headers, so their own extensions do not count).
fn strict_c(settings: &Settings, source: &Path, dir: &Path) -> Result<(), String> {
    strict_c_with(
        settings.tools.gcc.as_deref(),
        settings.tools.clang.as_deref(),
        &settings.tools.csmith_include,
        source,
        dir,
        settings.tool_timeout,
    )
}

fn strict_c_with(
    gcc: Option<&Path>,
    clang: Option<&Path>,
    csmith_include: &Path,
    source: &Path,
    dir: &Path,
    timeout: Duration,
) -> Result<(), String> {
    for (compiler, clang) in [(gcc, false), (clang, true)] {
        let compiler = compiler.ok_or("strict C check needs gcc and clang")?;
        let mut args: Vec<String> = STRICT_C_FLAGS.iter().map(|s| s.to_string()).collect();
        if clang {
            args.push("-Werror=sometimes-uninitialized".into());
            args.push("-Werror=deprecated-non-prototype".into());
        } else {
            args.push("-Werror=old-style-definition".into());
        }
        args.extend([
            "-isystem".into(),
            csmith_include.display().to_string(),
            source.display().to_string(),
        ]);
        let out = process::run(compiler, &args, dir, timeout, 1 << 16);
        if !out.status.success() {
            return Err(format!(
                "{}: {}",
                compiler.display(),
                out.stderr_text()
                    .lines()
                    .find(|line| line.contains("error"))
                    .unwrap_or("")
            ));
        }
    }
    Ok(())
}

fn ub_guard(settings: &Settings, source: &Path, dir: &Path) -> Option<Vec<u8>> {
    let sandbox = settings.sandbox.as_ref()?;
    fs::create_dir_all(dir).ok()?;
    strict_c(settings, source, dir).ok()?;
    let include = format!("-I{}", settings.tools.csmith_include.display());
    let mut outputs = Vec::new();
    let builds = [
        (
            settings.tools.gcc.as_ref(),
            vec!["-fsanitize=undefined", "-fno-sanitize-recover=all"],
            "ub-gcc.bin",
        ),
        (settings.tools.clang.as_ref(), vec![], "ub-clang.bin"),
    ];
    for (compiler, extra, binary) in builds {
        let compiler = compiler?;
        let mut args: Vec<String> = vec!["-O0".into(), "-w".into(), include.clone()];
        args.extend(extra.into_iter().map(String::from));
        args.extend([
            "-o".into(),
            dir.join(binary).display().to_string(),
            source.display().to_string(),
        ]);
        let out = process::run(compiler, &args, dir, settings.tool_timeout, 1 << 16);
        if !out.status.success() {
            return None;
        }
        let run = sandbox.execute(&dir.join(binary), dir);
        if !run.status.success() || !run.stderr.is_empty() || run.truncated {
            return None;
        }
        outputs.push(run.stdout);
    }
    (outputs[0] == outputs[1]).then(|| outputs.remove(0))
}

fn minimize(
    common: &Common,
    spec: CaseSpec,
    timeout: Duration,
    jobs: usize,
) -> Result<ExitCode, String> {
    let (settings, _) = settings(common)?;
    let creduce = settings
        .tools
        .creduce
        .clone()
        .ok_or("C-Reduce is not installed (`creduce`)")?;
    let id = spec.id();
    let case_dir = case_dir(common, &id);
    let record = fs::read_to_string(case_dir.join("case.json")).map_err(|_| {
        format!(
            "no recorded case {id} under {} (run or reproduce it first)",
            case_dir.display()
        )
    })?;
    let verdict = json::string_field(&record, "verdict")
        .and_then(|v| Verdict::parse(&v))
        .ok_or("case.json has no verdict")?;
    let stage = json::string_field(&record, "stage").unwrap_or_default();
    if verdict == Verdict::Equivalent {
        return Err(format!("{id} is Equivalent: nothing to minimize"));
    }
    let original = case_dir.join("orig.c");
    if !original.is_file() {
        return Err(format!(
            "{} is gone (retention removed it?): reproduce the case first",
            original.display()
        ));
    }
    let work = case_dir.join("minimize");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    fs::copy(&original, work.join("orig.c")).map_err(|e| e.to_string())?;
    let xtask = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut passthrough = vec![
        "--out".to_string(),
        common.out.display().to_string(),
        "--fission".to_string(),
        settings.tools.fission.display().to_string(),
        "--timeout-s".to_string(),
        common.timeout.as_secs().to_string(),
        "--mem-mb".to_string(),
        common.mem_mb.to_string(),
        "--recompile-opt".to_string(),
        common.recompile_opt.name().to_string(),
        "--no-localize".to_string(),
    ];
    passthrough.extend([
        "--case".into(),
        id.clone(),
        "--expect".into(),
        verdict.name().into(),
        "--stage".into(),
        stage,
    ]);
    let script = format!(
        "#!/bin/sh\n# C-Reduce predicate for {id}: exit 0 when orig.c still fails the same way.\nexec {} semantic-fuzz interesting {} --source orig.c >/dev/null 2>&1\n",
        shell_quote(&xtask.display().to_string()),
        passthrough
            .iter()
            .map(|a| shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let script_path = work.join("interesting.sh");
    write(&script_path, &script)?;
    let _ = process::run(
        Path::new("/bin/chmod"),
        &["+x".into(), script_path.display().to_string()],
        &work,
        Duration::from_secs(5),
        1024,
    );
    println!(
        "minimizing {id} ({verdict}) with C-Reduce in {}",
        work.display()
    );
    let args = vec![
        "--n".to_string(),
        jobs.to_string(),
        script_path.display().to_string(),
        "orig.c".to_string(),
    ];
    let out = process::run(&creduce, &args, &work, timeout, 1 << 22);
    let _ = fs::write(
        work.join("creduce.log"),
        [out.stdout.as_slice(), out.stderr.as_slice()].concat(),
    );
    if !out.status.success() {
        return Err(format!(
            "creduce {} (see {}): the predicate must hold on the unreduced program first",
            out.status.describe(),
            work.join("creduce.log").display()
        ));
    }
    let minimized = case_dir.join("minimized.c");
    fs::copy(work.join("orig.c"), &minimized).map_err(|e| e.to_string())?;
    let before = fs::metadata(&original).map_or(0, |m| m.len());
    let after = fs::metadata(&minimized).map_or(0, |m| m.len());
    println!(
        "{} bytes -> {} bytes: {}",
        before,
        after,
        minimized.display()
    );
    println!(
        "reproduce: {} --minimized",
        reproduce_command_for(&id, common)
    );
    Ok(ExitCode::SUCCESS)
}

fn shell_quote(text: &str) -> String {
    if text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./=:,".contains(c))
    {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// Replays every corpus entry and compares its verdict with the recorded one.
fn corpus_check(common: &Common, dir: &Path) -> Result<ExitCode, String> {
    let manifest = dir.join(corpus::MANIFEST);
    let text =
        fs::read_to_string(&manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
    let entries = corpus::parse_manifest(&text)?;
    if entries.is_empty() {
        return Err(format!("{} has no entries", manifest.display()));
    }
    let (settings, provenance) = settings(common)?;
    let out = common.out.join("corpus");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut failed = false;
    let mut lines = Vec::new();
    // A program that is not strict C proves nothing about the decompiler.
    let programs: BTreeSet<&str> = entries.iter().map(|e| e.program.as_str()).collect();
    let scratch = out.join("strict-c");
    fs::create_dir_all(&scratch).map_err(|e| format!("create {}: {e}", scratch.display()))?;
    for program in programs {
        let source = dir.join(format!("{program}.c"));
        if let Err(error) = strict_c(&settings, &source, &scratch) {
            failed = true;
            let line = format!("invalid   {program}.c is not strict C: {error}");
            println!("{line}");
            lines.push(line);
        }
    }
    for entry in &entries {
        let source = dir.join(format!("{}.c", entry.program));
        if !source.is_file() {
            return Err(format!("{} is missing", source.display()));
        }
        let case_dir = out.join(&entry.name);
        let result = pipeline::run_case(&settings, entry.case, &case_dir, &Source::File(source));
        let outcome = corpus::classify(entry.expect, result.verdict);
        failed |= outcome.fails_check();
        *counts
            .entry(outcome.to_string().to_lowercase())
            .or_default() += 1;
        let record = result
            .to_json(&settings_json(&settings))
            .field("corpus_entry", entry.name.as_str())
            .field("expected", entry.expect.name())
            .field("outcome", outcome.to_string().to_lowercase())
            .field("provenance", provenance.to_json());
        write(&case_dir.join("case.json"), &record.render())?;
        let mut line = format!(
            "{outcome:<9} {}: expected {}, got {}",
            entry.name, entry.expect, result.verdict
        );
        if result.verdict != entry.expect && !result.detail.is_empty() {
            line.push_str(&format!(" ({})", first_line(&result.detail, 160)));
        }
        if outcome == corpus::Outcome::Fixed {
            line.push_str(&format!(
                "\n          fixed: change its expect to Equivalent in {}",
                manifest.display()
            ));
        }
        println!("{line}");
        lines.push(line);
    }
    let tally: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
    let summary = format!("corpus: {} entries: {}", entries.len(), tally.join(", "));
    println!("{summary}");
    lines.push(summary);
    write(&out.join("summary.txt"), &(lines.join("\n") + "\n"))?;
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Adds a minimized case (or `--source FILE`, or a `--program` already in
/// the corpus) to the corpus with the verdict it gives now.
#[allow(clippy::too_many_arguments)]
fn corpus_add(
    common: &Common,
    dir: &Path,
    spec: CaseSpec,
    name: &str,
    note: &str,
    source: Option<&Path>,
    program: Option<&str>,
) -> Result<ExitCode, String> {
    if !corpus::valid_name(name) {
        return Err(format!(
            "`{name}` is not a corpus name (lower-case letters, digits, - and _)"
        ));
    }
    let manifest = dir.join(corpus::MANIFEST);
    let text = fs::read_to_string(&manifest).unwrap_or_default();
    let entries = corpus::parse_manifest(&text)?;
    if entries.iter().any(|entry| entry.name == name) {
        return Err(format!("{name} is already in {}", manifest.display()));
    }
    if source.is_some() && program.is_some() {
        return Err("give --source or --program, not both".into());
    }
    if let Some(program) = program
        && !corpus::valid_name(program)
    {
        return Err(format!("`{program}` is not a corpus program name"));
    }
    let from = match (source, program) {
        (Some(path), _) => path.to_path_buf(),
        (None, Some(program)) => dir.join(format!("{program}.c")),
        (None, None) => case_dir(common, &spec.id()).join("minimized.c"),
    };
    // The compilers run in a scratch directory, so a relative path must not
    // reach them as given.
    let from = std::path::absolute(&from).map_err(|e| format!("{}: {e}", from.display()))?;
    if !from.is_file() {
        return Err(format!(
            "no {} (run `minimize --case {}` first, or pass --source)",
            from.display(),
            spec.id()
        ));
    }
    let settings = base_settings(common)?;
    let scratch = common.out.join("corpus").join(name);
    fs::create_dir_all(&scratch).map_err(|e| format!("create {}: {e}", scratch.display()))?;
    strict_c(&settings, &from, &scratch).map_err(|e| {
        format!(
            "{} is not strict C ({e}); minimize it again",
            from.display()
        )
    })?;
    let result = pipeline::run_case(&settings, spec, &scratch, &Source::File(from.clone()));
    if matches!(
        result.verdict,
        Verdict::InfrastructureFailure | Verdict::Unsupported | Verdict::InvalidTestCase
    ) {
        return Err(format!(
            "{} gives {} here, so it cannot be an entry: {}",
            from.display(),
            result.verdict,
            result.detail
        ));
    }
    let entry = corpus::Entry {
        name: name.to_string(),
        program: program.unwrap_or(name).to_string(),
        case: spec,
        expect: result.verdict,
        note: note.to_string(),
    };
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    if program.is_none() {
        let to = dir.join(format!("{name}.c"));
        if to.exists() {
            return Err(format!("{} already exists", to.display()));
        }
        // C-Reduce leaves trailing blanks; the corpus is checked-in source.
        let text =
            fs::read_to_string(&from).map_err(|e| format!("read {}: {e}", from.display()))?;
        let trimmed: Vec<&str> = text.lines().map(str::trim_end).collect();
        write(&to, &(trimmed.join("\n") + "\n"))?;
    }
    let mut text = if text.is_empty() {
        format!("{}\n", corpus::HEADER)
    } else {
        text
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&entry.line());
    text.push('\n');
    write(&manifest, &text)?;
    println!("added {name}: {} ({})", result.verdict, spec.id());
    Ok(ExitCode::SUCCESS)
}

fn report_command(common: &Common, run: Option<&Path>) -> Result<ExitCode, String> {
    let run_dir = match run {
        Some(dir) => dir.to_path_buf(),
        None => {
            let latest = fs::read_to_string(common.out.join("latest-run"))
                .map_err(|_| format!("no run under {} (pass --run DIR)", common.out.display()))?;
            PathBuf::from(latest.trim())
        }
    };
    let rows = report::read_tsv(&run_dir.join("results.tsv"))?;
    let summary = report::summarize(&rows, Duration::ZERO);
    println!("{}", summary.to_text(&run_dir));
    Ok(ExitCode::SUCCESS)
}

/// Verifies the verifier: on cases that round-trip as Equivalent, the
/// controls must stay Equivalent and the mutants must be caught.
fn self_test(
    common: &Common,
    cases: u64,
    seed: u64,
    mutants: usize,
    jobs: usize,
    compiler: Compiler,
    opt: Opt,
) -> Result<ExitCode, String> {
    let (settings, provenance) = settings(common)?;
    let dir = common
        .out
        .join("self-test")
        .join(format!("seed{seed}-n{cases}-{}", unix_seconds()));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let specs: Vec<CaseSpec> = (0..cases)
        .map(|index| CaseSpec {
            profile: Profile::Scalar,
            seed: case::case_seed(seed, index),
            compiler,
            opt,
            arch: Arch::host().unwrap_or(Arch::X86_64),
            stripped: false,
        })
        .collect();
    let queue = Arc::new(Mutex::new(specs.into_iter()));
    let (send, receive) = mpsc::channel();
    for _ in 0..jobs {
        let queue = Arc::clone(&queue);
        let send = send.clone();
        let settings = settings.clone();
        let dir = dir.clone();
        thread::spawn(move || {
            loop {
                let next = queue.lock().ok().and_then(|mut q| q.next());
                let Some(spec) = next else { break };
                let outcome =
                    report::self_test_case(&settings, spec, &dir.join(spec.id()), mutants);
                if send.send(outcome).is_err() {
                    break;
                }
            }
        });
    }
    drop(send);
    let mut tally = report::SelfTest::default();
    for outcome in receive {
        eprintln!("self-test {}: {}", outcome.id, outcome.summary());
        tally.add(outcome);
    }
    let json = tally.to_json().field("provenance", provenance.to_json());
    write(&dir.join("self-test.json"), &json.render())?;
    let text = tally.to_text();
    write(&dir.join("self-test.txt"), &text)?;
    println!("{text}\nfiles: {}", dir.display());
    Ok(if tally.controls_failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn run_defaults_to_the_narrow_baseline() {
        let options = parse(&["run"]).unwrap();
        let Command::Run(run) = options.command else {
            panic!("not run")
        };
        assert_eq!(run.cases, 100);
        assert_eq!(run.seed, 42);
        assert_eq!(run.profile, Profile::Scalar);
        assert_eq!(run.compilers, [Compiler::Gcc]);
        assert_eq!(run.opts, [Opt::O0]);
        assert_eq!(run.stripping, [false]);
        assert!(options.common.localize);
        assert!(!options.common.verify);
    }

    #[test]
    fn the_matrix_options_take_lists() {
        let options = parse(&[
            "run",
            "--cases",
            "1000",
            "--seed",
            "7",
            "--compiler",
            "gcc,clang",
            "--opt",
            "O0,O2,Os",
            "--both",
        ])
        .unwrap();
        let Command::Run(run) = options.command else {
            panic!("not run")
        };
        assert_eq!(run.cases, 1000);
        assert_eq!(run.compilers, [Compiler::Gcc, Compiler::Clang]);
        assert_eq!(run.opts, [Opt::O0, Opt::O2, Opt::Os]);
        assert_eq!(run.stripping, [false, true]);
    }

    #[test]
    fn unknown_and_misplaced_options_are_errors() {
        assert!(parse(&["run", "--opt", "O9"]).is_err());
        assert!(parse(&["run", "--cases"]).is_err());
        assert!(parse(&["report", "--cases", "3"]).is_err());
        assert!(parse(&["reproduce"]).is_err());
        assert!(parse(&["fly"]).is_err());
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn corpus_commands_parse() {
        let options = parse(&["corpus"]).unwrap();
        let Command::Corpus { dir } = options.command else {
            panic!("not corpus")
        };
        assert!(dir.ends_with(corpus::DIR));
        let options = parse(&[
            "corpus-add",
            "--case",
            "scalar-868405494-gcc-O2-x86_64-unstripped",
            "--name",
            "sign-extend",
            "--note",
            "a note",
        ])
        .unwrap();
        let Command::CorpusAdd {
            case,
            name,
            note,
            source,
            ..
        } = options.command
        else {
            panic!("not corpus-add")
        };
        assert_eq!(case.opt, Opt::O2);
        assert_eq!(name, "sign-extend");
        assert_eq!(note, "a note");
        assert_eq!(source, None);
        assert!(parse(&["corpus-add", "--name", "x"]).is_err());
        assert!(parse(&["corpus", "--cases", "3"]).is_err());
    }

    #[test]
    fn the_checked_in_corpus_parses_and_has_its_programs() {
        let dir = repo_root().join(corpus::DIR);
        let text = fs::read_to_string(dir.join(corpus::MANIFEST)).unwrap();
        let entries = corpus::parse_manifest(&text).unwrap();
        assert!(!entries.is_empty());
        for entry in entries {
            let source = dir.join(format!("{}.c", entry.program));
            assert!(source.is_file(), "{} is missing", source.display());
        }
    }

    #[test]
    fn reproduce_takes_a_case_id_that_is_the_whole_recipe() {
        let options = parse(&[
            "reproduce",
            "--case",
            "scalar-123-clang-O2-x86_64-unstripped",
        ])
        .unwrap();
        let Command::Reproduce { case, minimized } = options.command else {
            panic!("not reproduce")
        };
        assert_eq!(case.seed, 123);
        assert_eq!(case.compiler, Compiler::Clang);
        assert!(!minimized);
        assert_eq!(
            reproduce_command(&case.id()),
            "cargo xtask semantic-fuzz reproduce --case scalar-123-clang-O2-x86_64-unstripped"
        );
    }

    #[test]
    fn options_that_change_a_verdict_go_into_the_reproduce_command() {
        let id = "scalar-123-clang-O2-x86_64-unstripped";
        let defaults = parse(&["run"]).unwrap();
        assert_eq!(verdict_options(&defaults.common), DEFAULT_VERDICT_OPTIONS);
        assert_eq!(
            reproduce_command_for(id, &defaults.common),
            reproduce_command(id)
        );
        let changed = parse(&["run", "--recompile-opt", "O2", "--timeout-s", "20"]).unwrap();
        assert_eq!(
            reproduce_command_for(id, &changed.common),
            format!(
                "{} --recompile-opt O2 --timeout-s 20 --mem-mb 512",
                reproduce_command(id)
            )
        );
    }

    #[test]
    fn a_relative_out_is_made_absolute() {
        let options = parse(&["run", "--out", "out/fuzz"]).unwrap();
        assert!(options.common.out.is_absolute());
        assert!(options.common.out.ends_with("out/fuzz"));
    }

    #[test]
    fn minimize_finds_a_case_that_only_reproduce_wrote() {
        let out = std::env::temp_dir().join(format!("sf-case-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        let mut options = parse(&["run"]).unwrap();
        options.common.out = out.clone();
        let id = "scalar-1-gcc-O0-x86_64-unstripped";
        assert_eq!(case_dir(&options.common, id), out.join("cases").join(id));
        write(&out.join("repro").join(id).join("case.json"), "{}").unwrap();
        assert_eq!(case_dir(&options.common, id), out.join("repro").join(id));
        // A case the run kept wins.
        write(
            &out.join("cases").join(id).join("orig.c"),
            "int main(void){}",
        )
        .unwrap();
        assert_eq!(case_dir(&options.common, id), out.join("cases").join(id));
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn shell_quoting_leaves_plain_words_alone() {
        assert_eq!(shell_quote("/a/b-c_d.e"), "/a/b-c_d.e");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

    #[test]
    #[ignore = "needs gcc, clang and Csmith's headers"]
    fn the_strict_c_check_refuses_what_ubsan_misses_and_accepts_the_corpus() {
        let gcc = tools::which("gcc").expect("gcc");
        let clang = tools::which("clang").expect("clang");
        let csmith = tools::which("csmith").expect("csmith");
        let include = tools::csmith_include(&csmith).expect("csmith.h");
        let dir = std::env::temp_dir().join(format!("sf-strict-c-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let check = |name: &str, body: &str| {
            let path = dir.join(format!("{name}.c"));
            fs::write(&path, format!("#include \"csmith.h\"\n{body}\n")).unwrap();
            strict_c_with(
                Some(&gcc),
                Some(&clang),
                &include,
                &path,
                &dir,
                Duration::from_secs(60),
            )
        };
        let refused = [
            (
                "falls-off",
                "int f(void) { } int main(void) { return f(); }",
            ),
            (
                "no-prototype",
                "int f(); int main(void) { return f(); } int f(int x) { return x; }",
            ),
            (
                "pointer-compare",
                "int main(void) { return safe_add_func_int64_t_s_s > 1; }",
            ),
            (
                "printf-format",
                "int64_t f; int main(void) { printf(\"%d\\n\", f); }",
            ),
            ("uninitialized", "int main(void) { int x; return x; }"),
        ];
        for (name, body) in refused {
            assert!(check(name, body).is_err(), "{name} was accepted");
        }
        assert_eq!(
            check(
                "fine",
                "int f(int x) { return x; } int main(void) { printf(\"%d\\n\", f(1)); }"
            ),
            Ok(())
        );
        let corpus = repo_root().join("xtask/semantic-fuzz-corpus");
        for entry in fs::read_dir(&corpus).unwrap().flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "c") {
                let result = strict_c_with(
                    Some(&gcc),
                    Some(&clang),
                    &include,
                    &path,
                    &dir,
                    Duration::from_secs(60),
                );
                assert_eq!(result, Ok(()), "{}", path.display());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
