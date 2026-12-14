//! One case, start to finish:
//!
//! 1. generate a C program with Csmith from the case's seed;
//! 2. compile it (`-Dstatic=` gives every generated function external
//!    linkage, so it can be replaced at link time, and stops the compiler
//!    from cloning a function under another name);
//! 3. run it twice in the sandbox and record its output and exit status;
//! 4. decompile the generated functions (`func_N`) with
//!    `fission_cli decomp --project`, which prints one translation unit;
//! 5. reconstruct: the original source without the bodies of those
//!    functions, linked with the decompiled translation unit compiled on its
//!    own; nothing in the decompiled code is edited;
//! 6. run the reconstruction in the sandbox under the same limits;
//! 7. compare stdout and exit status;
//! 8. for a behavioral difference, substitute one function at a time to find
//!    the functions that cause it, and ask `fission_cli verify` about them
//!    (its verdict is recorded beside the external one, never merged).
//!
//! The external result never depends on Fission's emulator or solver: both
//! sides run as native code in the sandbox, and only step 8 consults
//! `verify`.

use super::case::{Arch, CaseSpec, Compiler, Opt, Verdict};
use super::csource;
use super::json::{self, Json};
use super::process::{self, Output, Status};
use super::sandbox::Sandbox;
use super::tools::Tools;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How the decompiled translation unit is compiled. Fission prints machine
/// arithmetic as C arithmetic, so signed overflow wraps and memory is not
/// typed (`-fwrapv -fno-strict-aliasing`); these are the semantics the
/// reconstruction is held to, recorded in every case.
pub const RECONSTRUCTION_FLAGS: [&str; 4] = ["-w", "-fwrapv", "-fno-strict-aliasing", "-fcommon"];

#[derive(Clone, Debug)]
pub struct Settings {
    pub tools: Tools,
    pub sandbox: Option<Sandbox>,
    /// Optimization level the decompiled translation unit is recompiled at.
    pub recompile_opt: Opt,
    pub localize: bool,
    pub internal_verify: bool,
    pub tool_timeout: Duration,
    pub decompile_timeout: Duration,
}

/// What a case is built from: Csmith's output for its seed, or a given file
/// (a minimizer's candidate).
#[derive(Clone, Debug)]
pub enum Source {
    Generate,
    File(PathBuf),
}

/// One execution's observable behavior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Behavior {
    pub status: Status,
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
    pub millis: u128,
}

impl Behavior {
    fn from_output(output: &Output) -> Behavior {
        Behavior {
            status: output.status.clone(),
            stdout: output.stdout.clone(),
            stdout_truncated: output.truncated,
            millis: output.elapsed.as_millis(),
        }
    }

    /// The part compared: exit status and every byte of stdout.
    fn observable(&self) -> (&Status, &[u8]) {
        (&self.status, &self.stdout)
    }

    fn to_json(&self) -> Json {
        let text = String::from_utf8_lossy(&self.stdout);
        let shown: String = text.chars().take(4096).collect();
        Json::object()
            .field("status", self.status.describe())
            .field("stdout", shown)
            .field("stdout_bytes", self.stdout.len())
            .field("stdout_truncated", self.stdout_truncated)
            .field("millis", self.millis as u64)
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub name: String,
    pub address: u64,
}

/// The result of one case.
#[derive(Clone, Debug)]
pub struct CaseResult {
    pub spec: CaseSpec,
    pub verdict: Verdict,
    /// The step that decided the verdict.
    pub stage: &'static str,
    pub detail: String,
    pub targets: Vec<Target>,
    pub original: Option<Behavior>,
    pub reconstructed: Option<Behavior>,
    /// Functions whose substitution alone reproduces the difference.
    pub culprits: Vec<String>,
    pub localization: &'static str,
    /// `fission_cli verify --tier ground-truth` per culprit: (function, verdict text).
    pub internal_verify: Vec<(String, String)>,
    pub stage_millis: Vec<(&'static str, u128)>,
    pub millis: u128,
}

impl CaseResult {
    pub fn new(spec: CaseSpec) -> CaseResult {
        CaseResult {
            spec,
            verdict: Verdict::InfrastructureFailure,
            stage: "start",
            detail: String::new(),
            targets: Vec::new(),
            original: None,
            reconstructed: None,
            culprits: Vec::new(),
            localization: "not-run",
            internal_verify: Vec::new(),
            stage_millis: Vec::new(),
            millis: 0,
        }
    }

    fn end(
        mut self,
        verdict: Verdict,
        stage: &'static str,
        detail: impl Into<String>,
    ) -> CaseResult {
        self.verdict = verdict;
        self.stage = stage;
        self.detail = detail.into();
        self
    }

    /// A key that groups failures with the same cause: the verdict, the stage
    /// and the detail with numbers, paths and line positions removed.
    pub fn signature(&self) -> String {
        format!(
            "{}|{}|{}",
            self.verdict,
            self.stage,
            normalize_detail(&self.detail)
        )
    }

    pub fn to_json(&self, settings_json: &Json) -> Json {
        Json::object()
            .field("id", self.spec.id())
            .field("verdict", self.verdict.name())
            .field("stage", self.stage)
            .field("detail", self.detail.as_str())
            .field("signature", self.signature())
            .field(
                "spec",
                Json::object()
                    .field("profile", self.spec.profile.name())
                    .field("seed", self.spec.seed)
                    .field("compiler", self.spec.compiler.name())
                    .field("opt", self.spec.opt.name())
                    .field("arch", self.spec.arch.name())
                    .field("stripped", self.spec.stripped)
                    .field(
                        "csmith_args",
                        self.spec
                            .profile
                            .csmith_args()
                            .into_iter()
                            .map(Json::from)
                            .collect::<Vec<_>>(),
                    ),
            )
            .field("reconstruction", settings_json.clone())
            .field(
                "targets",
                self.targets
                    .iter()
                    .map(|t| {
                        Json::object()
                            .field("name", t.name.as_str())
                            .field("address", format!("{:#x}", t.address))
                    })
                    .collect::<Vec<_>>(),
            )
            .field("original", self.original.as_ref().map(Behavior::to_json))
            .field(
                "reconstructed",
                self.reconstructed.as_ref().map(Behavior::to_json),
            )
            .field(
                "localization",
                Json::object().field("method", self.localization).field(
                    "culprits",
                    self.culprits
                        .iter()
                        .map(|c| Json::from(c.as_str()))
                        .collect::<Vec<_>>(),
                ),
            )
            .field(
                "internal_verify",
                Json::Array(
                    self.internal_verify
                        .iter()
                        .map(|(function, verdict)| {
                            Json::object()
                                .field("function", function.as_str())
                                .field("tier", "ground-truth")
                                .field("verdict", verdict.as_str())
                        })
                        .collect(),
                ),
            )
            .field(
                "stage_millis",
                Json::Object(
                    self.stage_millis
                        .iter()
                        .map(|(stage, millis)| (stage.to_string(), Json::from(*millis as u64)))
                        .collect(),
                ),
            )
            .field("millis", self.millis as u64)
    }
}

/// Removes what differs between instances of one failure: numbers, paths,
/// `file:line:col:` prefixes and generated identifiers.
pub fn normalize_detail(detail: &str) -> String {
    let first = detail
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    // Words of letters, digits and `_`: a hex number (`2C41F396`, `255`)
    // becomes `N`; in any other word each digit run does (`func_15` ->
    // `func_N`).
    let mut out = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if word.chars().all(|c| c.is_ascii_hexdigit()) && word.chars().any(|c| c.is_ascii_digit()) {
            out.push('N');
        } else {
            let mut in_digits = false;
            for c in word.chars() {
                if c.is_ascii_digit() {
                    if !in_digits {
                        out.push('N');
                    }
                    in_digits = true;
                } else {
                    out.push(c);
                    in_digits = false;
                }
            }
        }
        word.clear();
    };
    for c in first.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    // `dec.c:N:N: error: ...` -> `error: ...`
    if let Some(index) = out.find("error:") {
        out = out[index..].to_string();
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Files of a case directory.
pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// A case built up to and including the original's execution.
pub struct Prepared {
    pub spec: CaseSpec,
    pub paths: Paths,
    pub source: String,
    pub original: Behavior,
    pub targets: Vec<Target>,
    pub rest_object: PathBuf,
}

fn compiler_path<'a>(tools: &'a Tools, compiler: Compiler) -> Result<&'a Path, String> {
    match compiler {
        Compiler::Gcc => tools.gcc.as_deref(),
        Compiler::Clang => tools.clang.as_deref(),
    }
    .ok_or_else(|| format!("{} is not installed", compiler.name()))
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Flags the original program (and the rest of it, around the substituted
/// functions) is compiled with.
pub fn original_flags(tools: &Tools, opt: Opt) -> Vec<String> {
    vec![
        opt.flag(),
        "-w".to_string(),
        format!("-I{}", tools.csmith_include.display()),
        "-Dstatic=".to_string(),
    ]
}

/// The first `count` non-empty lines, starting at the first `error:` line
/// when there is one (compiler context lines such as `In function` say
/// little on their own).
fn first_lines(text: &str, count: usize) -> String {
    let start = text
        .find("error:")
        .map_or(0, |at| text[..at].rfind('\n').map_or(0, |nl| nl + 1));
    text[start..]
        .lines()
        .filter(|line| !line.trim().is_empty())
        .take(count)
        .collect::<Vec<_>>()
        .join("\n")
}

fn record(result: &mut CaseResult, stage: &'static str, start: Instant) {
    result
        .stage_millis
        .push((stage, start.elapsed().as_millis()));
}

/// Runs the whole pipeline for `spec` in `dir` (created; existing contents
/// are replaced).
pub fn run_case(settings: &Settings, spec: CaseSpec, dir: &Path, source: &Source) -> CaseResult {
    let start = Instant::now();
    let mut result = CaseResult::new(spec);
    let _ = fs::remove_dir_all(dir);
    if let Err(error) = fs::create_dir_all(dir) {
        return result.end(
            Verdict::InfrastructureFailure,
            "start",
            format!("create {}: {error}", dir.display()),
        );
    }
    let mut result = match prepare(settings, spec, dir, source, &mut result) {
        Some(prepared) => decompile_and_compare(settings, &prepared, result),
        None => result,
    };
    result.millis = start.elapsed().as_millis();
    result
}

/// Steps 1-3 and the reconstruction's fixed half (the original without its
/// generated function bodies). `None` when the case ended; `result` then
/// holds its verdict.
pub fn prepare(
    settings: &Settings,
    spec: CaseSpec,
    dir: &Path,
    source: &Source,
    result: &mut CaseResult,
) -> Option<Prepared> {
    let paths = Paths {
        dir: dir.to_path_buf(),
    };
    let tools = &settings.tools;
    let fail = |result: &mut CaseResult, verdict, stage, detail: String| {
        result.verdict = verdict;
        result.stage = stage;
        result.detail = detail;
        None
    };

    if spec.stripped {
        return fail(
            result,
            Verdict::Unsupported,
            "matrix",
            "stripped binaries: link-level substitution needs the original symbol names; not implemented".into(),
        );
    }
    if Arch::host() != Some(spec.arch) {
        return fail(
            result,
            Verdict::Unsupported,
            "matrix",
            format!(
                "no execution environment for {} on this {} host (no cross toolchain and runner wired up)",
                spec.arch.name(),
                std::env::consts::ARCH
            ),
        );
    }
    let compiler = match compiler_path(tools, spec.compiler) {
        Ok(path) => path,
        Err(error) => return fail(result, Verdict::Unsupported, "matrix", error),
    };
    let Some(sandbox) = settings.sandbox.as_ref() else {
        return fail(
            result,
            Verdict::InfrastructureFailure,
            "sandbox",
            "no sandbox: refusing to execute".into(),
        );
    };

    // 1. Generate (or take the given file).
    let step = Instant::now();
    let source_path = paths.file("orig.c");
    match source {
        Source::Generate => {
            let mut args = strings(&spec.profile.csmith_args());
            args.extend([
                "--seed".to_string(),
                spec.seed.to_string(),
                "-o".to_string(),
                "orig.c".to_string(),
            ]);
            let out = process::run(&tools.csmith, &args, dir, settings.tool_timeout, 1 << 20);
            if !out.status.success() || !source_path.is_file() {
                return fail(
                    result,
                    Verdict::InfrastructureFailure,
                    "generate",
                    format!(
                        "csmith {}: {}",
                        out.status.describe(),
                        first_lines(&out.stderr_text(), 3)
                    ),
                );
            }
        }
        Source::File(path) => {
            if let Err(error) = fs::copy(path, &source_path) {
                return fail(
                    result,
                    Verdict::InfrastructureFailure,
                    "generate",
                    format!("copy {}: {error}", path.display()),
                );
            }
        }
    }
    let Ok(text) = fs::read_to_string(&source_path) else {
        return fail(
            result,
            Verdict::InfrastructureFailure,
            "generate",
            "orig.c is not UTF-8".into(),
        );
    };
    record(result, "generate", step);

    // 2. Compile the original.
    let step = Instant::now();
    let mut args = original_flags(tools, spec.opt);
    args.extend([
        "-o".to_string(),
        "orig.bin".to_string(),
        "orig.c".to_string(),
    ]);
    let out = process::run(compiler, &args, dir, settings.tool_timeout, 1 << 20);
    if !out.status.success() {
        return fail(
            result,
            Verdict::InvalidTestCase,
            "compile-original",
            format!(
                "{} {}: {}",
                spec.compiler.name(),
                out.status.describe(),
                first_lines(&out.stderr_text(), 3)
            ),
        );
    }
    record(result, "compile-original", step);

    // 3. Run it twice: a program whose output changes between runs is no test.
    let step = Instant::now();
    let binary = paths.file("orig.bin");
    let first = Behavior::from_output(&sandbox.execute(&binary, dir));
    result.original = Some(first.clone());
    match &first.status {
        Status::TimedOut => {
            return fail(
                result,
                Verdict::InvalidTestCase,
                "execute-original",
                "the original does not finish within the limits".into(),
            );
        }
        Status::Exit(0) => {}
        Status::SpawnFailed(reason) => {
            return fail(
                result,
                Verdict::InfrastructureFailure,
                "execute-original",
                reason.clone(),
            );
        }
        other => {
            return fail(
                result,
                Verdict::OriginalExecutionFailure,
                "execute-original",
                format!("the original ended with {}", other.describe()),
            );
        }
    }
    if first.stdout_truncated {
        return fail(
            result,
            Verdict::InvalidTestCase,
            "execute-original",
            "the original's output exceeds the cap".into(),
        );
    }
    let second = Behavior::from_output(&sandbox.execute(&binary, dir));
    if second.observable() != first.observable() {
        return fail(
            result,
            Verdict::InvalidTestCase,
            "execute-original",
            "the original's behavior differs between two runs".into(),
        );
    }
    record(result, "execute-original", step);

    // Targets: generated functions the binary defines as symbols.
    let step = Instant::now();
    let definitions = match csource::generated_definitions(&text) {
        Ok(definitions) => definitions,
        Err(error) => {
            return fail(
                result,
                Verdict::InvalidTestCase,
                "targets",
                format!("source layout: {error}"),
            );
        }
    };
    let defined: BTreeSet<String> = definitions.into_iter().map(|d| d.name).collect();
    let symbols = match function_symbols(tools, &binary, settings.tool_timeout) {
        Ok(symbols) => symbols,
        Err(error) => return fail(result, Verdict::InfrastructureFailure, "targets", error),
    };
    let targets: Vec<Target> = symbols
        .into_iter()
        .filter(|(name, _)| defined.contains(name))
        .map(|(name, address)| Target { name, address })
        .collect();
    if targets.is_empty() {
        return fail(
            result,
            Verdict::InvalidTestCase,
            "targets",
            "no generated function survives as a symbol".into(),
        );
    }
    result.targets = targets.clone();
    let names: BTreeSet<String> = targets.iter().map(|t| t.name.clone()).collect();

    // The fixed half of the reconstruction.
    let rest = match csource::without_definitions(&text, &names) {
        Ok(rest) => rest,
        Err(error) => return fail(result, Verdict::InfrastructureFailure, "reconstruct", error),
    };
    let rest_object = paths.file("rest.o");
    if let Err(error) = compile_object(
        settings,
        spec.compiler,
        &original_flags(tools, spec.opt),
        &rest,
        &paths.file("rest.c"),
        &rest_object,
    ) {
        return fail(
            result,
            Verdict::InfrastructureFailure,
            "reconstruct",
            format!("the original without its targets does not compile: {error}"),
        );
    }
    record(result, "targets", step);
    Some(Prepared {
        spec,
        paths,
        source: text,
        original: first,
        targets,
        rest_object,
    })
}

/// `nm`'s defined text symbols named `func_N`, with their addresses.
fn function_symbols(
    tools: &Tools,
    binary: &Path,
    timeout: Duration,
) -> Result<Vec<(String, u64)>, String> {
    let out = process::run(
        &tools.nm,
        &["--defined-only".to_string(), binary.display().to_string()],
        Path::new("/"),
        timeout,
        1 << 22,
    );
    if !out.status.success() {
        return Err(format!(
            "nm {}: {}",
            out.status.describe(),
            out.stderr_text().trim()
        ));
    }
    Ok(parse_nm(&out.stdout_text()))
}

pub fn parse_nm(text: &str) -> Vec<(String, u64)> {
    let mut symbols: Vec<(String, u64)> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let address = u64::from_str_radix(words.next()?, 16).ok()?;
            let kind = words.next()?;
            let name = words.next()?;
            (matches!(kind, "T" | "t") && csource::is_generated_function(name))
                .then(|| (name.to_string(), address))
        })
        .collect();
    symbols.sort_by_key(|(_, address)| *address);
    symbols
}

/// Writes `text` to `source_path` and compiles it to `object`.
pub fn compile_object(
    settings: &Settings,
    compiler: Compiler,
    flags: &[String],
    text: &str,
    source_path: &Path,
    object: &Path,
) -> Result<(), String> {
    fs::write(source_path, text)
        .map_err(|error| format!("write {}: {error}", source_path.display()))?;
    let compiler_path = compiler_path(&settings.tools, compiler)?;
    let mut args = flags.to_vec();
    args.extend([
        "-c".to_string(),
        "-o".to_string(),
        object.display().to_string(),
        source_path.display().to_string(),
    ]);
    let dir = source_path.parent().unwrap_or(Path::new("/"));
    let out = process::run(compiler_path, &args, dir, settings.tool_timeout, 1 << 20);
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}: {}",
            out.status.describe(),
            first_lines(&out.stderr_text(), 4)
        ))
    }
}

/// Flags the decompiled translation unit is compiled with.
pub fn reconstruction_flags(settings: &Settings) -> Vec<String> {
    let mut flags = vec![settings.recompile_opt.flag()];
    flags.extend(strings(&RECONSTRUCTION_FLAGS));
    flags
}

pub fn reconstruction_json(settings: &Settings) -> Json {
    Json::object()
        .field(
            "method",
            "link-level substitution of every generated function (func_N) the binary defines",
        )
        .field("original_flags_extra", vec!["-w", "-Dstatic="])
        .field(
            "decompiled_flags",
            reconstruction_flags(settings)
                .into_iter()
                .map(Json::from)
                .collect::<Vec<_>>(),
        )
        .field("compared", "exit status and every byte of stdout")
}

/// Steps 4-8 on a prepared case.
fn decompile_and_compare(
    settings: &Settings,
    prepared: &Prepared,
    mut result: CaseResult,
) -> CaseResult {
    let step = Instant::now();
    let decompiled = match decompile(settings, prepared) {
        Ok(text) => text,
        Err((verdict, detail)) => return result.end(verdict, "decompile", detail),
    };
    record(&mut result, "decompile", step);

    let step = Instant::now();
    let outcome = reconstruct_and_run(settings, prepared, &decompiled, "recon", None);
    record(&mut result, "reconstruct-execute", step);
    result.reconstructed = outcome.behavior.clone();
    let mut result = result.end(outcome.verdict, outcome.stage, outcome.detail);
    if result.verdict.is_behavioral_defect() && settings.localize {
        let step = Instant::now();
        localize(settings, prepared, &mut result);
        record(&mut result, "localize", step);
    }
    result
}

/// Decompiles the targets into `dec.c`. `Err` carries the verdict.
pub fn decompile(settings: &Settings, prepared: &Prepared) -> Result<String, (Verdict, String)> {
    let paths = &prepared.paths;
    let addresses: String = prepared
        .targets
        .iter()
        .map(|t| format!("{:#x}\n", t.address))
        .collect();
    fs::write(paths.file("targets.txt"), addresses).map_err(|error| {
        (
            Verdict::InfrastructureFailure,
            format!("write targets.txt: {error}"),
        )
    })?;
    let args = vec![
        "decomp".to_string(),
        "orig.bin".to_string(),
        "--project".to_string(),
        "--addresses-file".to_string(),
        "targets.txt".to_string(),
        "--no-header".to_string(),
        "--no-warnings".to_string(),
        "--timeout-ms".to_string(),
        settings.decompile_timeout.as_millis().to_string(),
        "--output".to_string(),
        "dec.c".to_string(),
    ];
    let wall = settings.decompile_timeout * 2 + Duration::from_secs(60);
    let out = process::run(&settings.tools.fission, &args, &paths.dir, wall, 1 << 22);
    let _ = fs::write(paths.file("decompile.stderr"), &out.stderr);
    match &out.status {
        Status::Exit(0) => {}
        Status::TimedOut => {
            return Err((
                Verdict::DecompilationFailure,
                "fission_cli did not finish within the wall-clock limit".into(),
            ));
        }
        other => {
            return Err((
                Verdict::DecompilationFailure,
                format!(
                    "fission_cli {}: {}",
                    other.describe(),
                    first_lines(&out.stderr_text(), 3)
                ),
            ));
        }
    }
    let text = fs::read_to_string(paths.file("dec.c"))
        .map_err(|error| (Verdict::DecompilationFailure, format!("no dec.c: {error}")))?;
    let printed: BTreeSet<String> = csource::generated_definitions(&text)
        .map_err(|error| {
            (
                Verdict::DecompilationFailure,
                format!("decompiled unit layout: {error}"),
            )
        })?
        .into_iter()
        .map(|d| d.name)
        .collect();
    let missing: Vec<&str> = prepared
        .targets
        .iter()
        .map(|t| t.name.as_str())
        .filter(|name| !printed.contains(*name))
        .collect();
    if !missing.is_empty() {
        return Err((
            Verdict::DecompilationFailure,
            format!("not printed as a C definition: {}", missing.join(", ")),
        ));
    }
    Ok(text)
}

/// The end of one reconstruction attempt.
pub struct Outcome {
    pub verdict: Verdict,
    pub stage: &'static str,
    pub detail: String,
    pub behavior: Option<Behavior>,
}

/// Compiles `decompiled` as `<tag>.dec.c`, links it with `rest` (the case's
/// `rest.o` unless given), runs the result and compares it with the original.
pub fn reconstruct_and_run(
    settings: &Settings,
    prepared: &Prepared,
    decompiled: &str,
    tag: &str,
    objects: Option<(&Path, &Path)>,
) -> Outcome {
    let paths = &prepared.paths;
    let spec_compiler = prepared.spec.compiler;
    let outcome = |verdict, stage, detail: String, behavior| Outcome {
        verdict,
        stage,
        detail,
        behavior,
    };
    let (rest, decompiled_object) = match objects {
        Some((rest, object)) => (rest.to_path_buf(), object.to_path_buf()),
        None => {
            let object = paths.file(&format!("{tag}.dec.o"));
            if let Err(error) = compile_object(
                settings,
                spec_compiler,
                &reconstruction_flags(settings),
                decompiled,
                &paths.file(&format!("{tag}.dec.c")),
                &object,
            ) {
                return outcome(Verdict::RecompilationFailure, "recompile", error, None);
            }
            (prepared.rest_object.clone(), object)
        }
    };
    let binary = paths.file(&format!("{tag}.bin"));
    if let Err(error) = link(
        settings,
        spec_compiler,
        &[&rest, &decompiled_object],
        &binary,
    ) {
        return outcome(Verdict::RecompilationFailure, "link", error, None);
    }
    let Some(sandbox) = settings.sandbox.as_ref() else {
        return outcome(
            Verdict::InfrastructureFailure,
            "sandbox",
            "no sandbox".into(),
            None,
        );
    };
    let mut behavior = Behavior::from_output(&sandbox.execute(&binary, &paths.dir));
    let mut verdict = compare(&prepared.original, &behavior);
    if matches!(verdict, Verdict::Timeout | Verdict::InfrastructureFailure) {
        // A timeout can be load (other workers, a slower -O0 build of the
        // same code) and a sandbox failure can be transient: run it once
        // more before keeping either.
        behavior = Behavior::from_output(&sandbox.execute(&binary, &paths.dir));
        verdict = compare(&prepared.original, &behavior);
    }
    let detail = match verdict {
        Verdict::Equivalent => String::new(),
        Verdict::Timeout => {
            "the reconstruction did not finish within the wall limit, twice (the original \
             finished within it)"
                .to_string()
        }
        Verdict::InfrastructureFailure => match &behavior.status {
            Status::SpawnFailed(reason) => reason.clone(),
            other => other.describe(),
        },
        Verdict::ReconstructedExecutionFailure => format!(
            "the reconstruction ended with {}",
            behavior.status.describe()
        ),
        _ => describe_difference(&prepared.original, &behavior),
    };
    outcome(verdict, "execute-reconstructed", detail, Some(behavior))
}

fn link(
    settings: &Settings,
    compiler: Compiler,
    objects: &[&Path],
    binary: &Path,
) -> Result<(), String> {
    let compiler_path = compiler_path(&settings.tools, compiler)?;
    let mut args: Vec<String> = objects.iter().map(|o| o.display().to_string()).collect();
    args.extend(["-o".to_string(), binary.display().to_string()]);
    let out = process::run(
        compiler_path,
        &args,
        Path::new("/"),
        settings.tool_timeout,
        1 << 20,
    );
    if out.status.success() {
        return Ok(());
    }
    let text = out.stderr_text();
    let mut undefined: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split("undefined reference to ").nth(1))
        .map(|name| name.trim_matches(|c| c == '`' || c == '\'' || c == '"'))
        .collect();
    undefined.sort();
    undefined.dedup();
    if undefined.is_empty() {
        Err(format!(
            "{}: {}",
            out.status.describe(),
            first_lines(&text, 4)
        ))
    } else {
        Err(format!("undefined reference to {}", undefined.join(", ")))
    }
}

/// Compares the reconstruction's behavior with the original's.
pub fn compare(original: &Behavior, reconstructed: &Behavior) -> Verdict {
    match &reconstructed.status {
        Status::TimedOut => Verdict::Timeout,
        Status::SpawnFailed(_) => Verdict::InfrastructureFailure,
        status
            if reconstructed.observable() == original.observable()
                && !reconstructed.stdout_truncated =>
        {
            let _ = status;
            Verdict::Equivalent
        }
        Status::Signal(_) => Verdict::ReconstructedExecutionFailure,
        Status::Exit(code) if *code != 0 && reconstructed.stdout.is_empty() => {
            Verdict::ReconstructedExecutionFailure
        }
        _ => Verdict::SemanticMismatch,
    }
}

fn describe_difference(original: &Behavior, reconstructed: &Behavior) -> String {
    let left = String::from_utf8_lossy(&original.stdout);
    let right = String::from_utf8_lossy(&reconstructed.stdout);
    let differing = left
        .lines()
        .zip(right.lines())
        .find(|(a, b)| a != b)
        .map(|(a, b)| format!("expected `{a}`, got `{b}`"));
    match differing {
        Some(line) => line,
        None if original.status != reconstructed.status => format!(
            "exit {} instead of {}",
            reconstructed.status.describe(),
            original.status.describe()
        ),
        None => format!("output length {} instead of {}", right.len(), left.len()),
    }
}

/// Weakens every global symbol of `object` into `weak`: linked with an
/// object that defines the same symbols, the other object's win.
pub fn weaken(settings: &Settings, object: &Path, weak: &Path) -> Result<(), String> {
    let out = process::run(
        &settings.tools.objcopy,
        &[
            "--weaken".to_string(),
            object.display().to_string(),
            weak.display().to_string(),
        ],
        Path::new("/"),
        settings.tool_timeout,
        1 << 16,
    );
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "objcopy {}: {}",
            out.status.describe(),
            out.stderr_text().trim()
        ))
    }
}

/// Substitutes the decompiled version of one target at a time (the rest of
/// the program, the other targets included, stays original) and records the
/// targets whose substitution alone changes the behavior.
fn localize(settings: &Settings, prepared: &Prepared, result: &mut CaseResult) {
    let paths = &prepared.paths;
    let weak = paths.file("recon.dec.weak.o");
    if let Err(error) = weaken(settings, &paths.file("recon.dec.o"), &weak) {
        result.localization = "failed";
        result.detail.push_str(&format!(" (localization: {error})"));
        return;
    }
    let spec = result.spec;
    for target in &prepared.targets {
        let one: BTreeSet<String> = [target.name.clone()].into();
        let tag = format!("only_{}", target.name);
        let Ok(rest) = csource::without_definitions(&prepared.source, &one) else {
            continue;
        };
        let rest_object = paths.file(&format!("{tag}.rest.o"));
        if compile_object(
            settings,
            spec.compiler,
            &original_flags(&settings.tools, spec.opt),
            &rest,
            &paths.file(&format!("{tag}.rest.c")),
            &rest_object,
        )
        .is_err()
        {
            continue;
        }
        let outcome =
            reconstruct_and_run(settings, prepared, "", &tag, Some((&rest_object, &weak)));
        // A substitution that could not be run says nothing about it.
        if !matches!(
            outcome.verdict,
            Verdict::Equivalent | Verdict::InfrastructureFailure | Verdict::Unsupported
        ) {
            result.culprits.push(target.name.clone());
        }
    }
    result.localization = match result.culprits.len() {
        0 => "interaction (no single substitution reproduces it)",
        _ => "single-function substitution",
    };
    if settings.internal_verify {
        for culprit in result.culprits.clone() {
            let Some(target) = prepared.targets.iter().find(|t| t.name == culprit) else {
                continue;
            };
            result
                .internal_verify
                .push((culprit, internal_verify(settings, prepared, target.address)));
        }
    }
}

/// `fission_cli verify --tier ground-truth` on one function; its own
/// verdict, kept apart from the external one.
fn internal_verify(settings: &Settings, prepared: &Prepared, address: u64) -> String {
    let args = vec![
        "verify".to_string(),
        "orig.bin".to_string(),
        "--addr".to_string(),
        format!("{address:#x}"),
        "--tier".to_string(),
        "ground-truth".to_string(),
        "--json".to_string(),
    ];
    let out = process::run(
        &settings.tools.fission,
        &args,
        &prepared.paths.dir,
        settings.decompile_timeout * 2,
        1 << 22,
    );
    let text = out.stdout_text();
    let _ = fs::write(
        prepared.paths.file(&format!("verify-{address:#x}.json")),
        &text,
    );
    json::string_field(&text, "ground_truth").unwrap_or_else(|| {
        format!(
            "no verdict ({}): {}",
            out.status.describe(),
            first_lines(&out.stderr_text(), 1)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn behavior(status: Status, stdout: &str) -> Behavior {
        Behavior {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stdout_truncated: false,
            millis: 1,
        }
    }

    #[test]
    fn identical_behavior_is_equivalent_and_any_difference_is_not() {
        let original = behavior(Status::Exit(0), "checksum = 1A2B\n");
        assert_eq!(
            compare(&original, &behavior(Status::Exit(0), "checksum = 1A2B\n")),
            Verdict::Equivalent
        );
        assert_eq!(
            compare(&original, &behavior(Status::Exit(0), "checksum = 1A2C\n")),
            Verdict::SemanticMismatch
        );
        assert_eq!(
            compare(&original, &behavior(Status::Exit(1), "checksum = 1A2B\n")),
            Verdict::SemanticMismatch
        );
        assert_eq!(
            compare(&original, &behavior(Status::Signal(11), "")),
            Verdict::ReconstructedExecutionFailure
        );
        assert_eq!(
            compare(&original, &behavior(Status::Exit(134), "")),
            Verdict::ReconstructedExecutionFailure
        );
        assert_eq!(
            compare(&original, &behavior(Status::TimedOut, "")),
            Verdict::Timeout
        );
        // The sandbox did not start the program: nothing ran, no verdict on it.
        assert_eq!(
            compare(
                &original,
                &behavior(Status::SpawnFailed("sandbox: bwrap: ...".into()), "")
            ),
            Verdict::InfrastructureFailure
        );
    }

    #[test]
    fn truncated_output_is_never_equivalent() {
        let original = behavior(Status::Exit(0), "x");
        let mut reconstructed = behavior(Status::Exit(0), "x");
        reconstructed.stdout_truncated = true;
        assert_ne!(compare(&original, &reconstructed), Verdict::Equivalent);
    }

    #[test]
    fn nm_output_gives_generated_functions_in_address_order() {
        let text = "0000000000001189 T main\n00000000000012a0 T func_7\n0000000000001200 t func_1\n\
                    0000000000004010 D g_2\n00000000000013a0 T func_1.part.0\n                 U printf\n";
        assert_eq!(
            parse_nm(text),
            [
                ("func_1".to_string(), 0x1200),
                ("func_7".to_string(), 0x12a0)
            ]
        );
    }

    #[test]
    fn failure_signatures_ignore_positions_numbers_and_names() {
        assert_eq!(
            normalize_detail("dec.c:172:14: error: too few arguments to function 'func_19'"),
            "error: too few arguments to function 'func_N'"
        );
        assert_eq!(
            normalize_detail("undefined reference to __sborrow"),
            normalize_detail("undefined reference to __sborrow")
        );
        assert_eq!(
            normalize_detail("expected `checksum = 1A`, got `checksum = 2B`"),
            "expected `checksum = N`, got `checksum = N`"
        );
        assert_eq!(
            normalize_detail("expected `checksum = ADF7F4BC`, got `checksum = 7974F635`"),
            "expected `checksum = N`, got `checksum = N`"
        );
    }
}
