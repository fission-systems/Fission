//! Compile and evaluate Rhai scripts against a [`LoadedBinary`].

use crate::error::ScriptError;
use crate::host::{self, BinaryHost};
use crate::limits::ScriptLimits;
use crate::result::{
    LimitsEcho, SCHEMA_VERSION, ScriptDiagnostic, ScriptRunResult, ScriptRunStatus,
};
use crate::sandbox;
use fission_loader::loader::LoadedBinary;
use rhai::Dynamic;
use std::sync::{Arc, Mutex, atomic::AtomicBool};
use std::time::{Duration, Instant};

pub fn check_script(source: &str) -> Result<(), ScriptError> {
    let engine = sandbox::new_engine_for_compile_check();
    engine
        .compile(source)
        .map_err(|e| ScriptError::Compile(e.to_string()))?;
    Ok(())
}

/// What a run is allowed to reach beyond the binary's inventory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptOptions {
    /// Launch the binary under the emulator and hand the script a `machine`.
    ///
    /// Off by default: launching costs a real program load, and a script that
    /// only reads the inventory should not pay for an emulator it never
    /// touches. It is also the difference between a script that inspects a
    /// file and one that runs it.
    pub machine: bool,
    /// Record the machine's execution, a snapshot every this many
    /// instructions, so the script can `machine.seek(step)` and
    /// `machine.back_step()`. `0` records nothing and those calls fail.
    /// Only meaningful with `machine`; it costs memory in proportion to the
    /// writes the program makes.
    pub record_interval: u64,
    /// Build the canonical disassembly-backed xref index and call graph for
    /// `binary.callers`, `binary.callees`, `binary.xrefs_to`, and related
    /// methods. Disabled by default because it decodes the whole binary.
    pub static_relations: bool,
}

pub fn run_script(
    binary: &LoadedBinary,
    script_source: &str,
    script_path_display: &str,
    limits: ScriptLimits,
) -> ScriptRunResult {
    run_script_with(
        binary,
        script_source,
        script_path_display,
        limits,
        ScriptOptions::default(),
    )
}

pub fn run_script_with(
    binary: &LoadedBinary,
    script_source: &str,
    script_path_display: &str,
    limits: ScriptLimits,
    options: ScriptOptions,
) -> ScriptRunResult {
    run_script_inner(
        binary,
        script_source,
        script_path_display,
        limits,
        options,
        None,
    )
}

/// Run a script against a machine the caller already has.
///
/// The CLI's `debug session` owns a live machine and runs a fixed command
/// list against it; this lets the same session hand that machine to a script
/// instead of launching a second copy of the program, so "set these
/// breakpoints, then loop" is one session rather than two.
#[cfg(feature = "emulator")]
pub fn run_script_on_machine(
    binary: &LoadedBinary,
    script_source: &str,
    script_path_display: &str,
    limits: ScriptLimits,
    machine: crate::api::machine::MachineHost,
) -> ScriptRunResult {
    run_script_inner(
        binary,
        script_source,
        script_path_display,
        limits,
        ScriptOptions {
            machine: true,
            ..ScriptOptions::default()
        },
        Some(machine),
    )
}

fn run_script_inner(
    binary: &LoadedBinary,
    script_source: &str,
    script_path_display: &str,
    limits: ScriptLimits,
    options: ScriptOptions,
    #[cfg(feature = "emulator")] existing: Option<crate::api::machine::MachineHost>,
    #[cfg(not(feature = "emulator"))] _existing: Option<()>,
) -> ScriptRunResult {
    let meta = host::script_meta(script_path_display.to_string());

    let findings = Arc::new(Mutex::new(Vec::new()));
    let halted = Arc::new(Mutex::new(None::<String>));

    let mut engine = sandbox::new_sandbox_engine();
    if let Err(e) = sandbox::configure_engine(&mut engine, &limits) {
        return ScriptRunResult {
            schema_version: SCHEMA_VERSION,
            tool: "fission-script",
            script: Some(meta),
            status: ScriptRunStatus::Error,
            findings: Vec::new(),
            diagnostics: vec![ScriptDiagnostic {
                severity: "error".into(),
                message: e.to_string(),
                span: None,
            }],
            limits: LimitsEcho::from_limits(&limits),
        };
    }

    if let Err(e) = host::register_emit(
        &mut engine,
        findings.clone(),
        limits.clone(),
        halted.clone(),
    ) {
        return ScriptRunResult {
            schema_version: SCHEMA_VERSION,
            tool: "fission-script",
            script: Some(meta),
            status: ScriptRunStatus::Error,
            findings: Vec::new(),
            diagnostics: vec![ScriptDiagnostic {
                severity: "error".into(),
                message: e.to_string(),
                span: None,
            }],
            limits: LimitsEcho::from_limits(&limits),
        };
    }

    host::register_helpers(&mut engine);

    let bin = Arc::new(binary.clone());
    if let Err(e) = host::register_binary(&mut engine) {
        return ScriptRunResult {
            schema_version: SCHEMA_VERSION,
            tool: "fission-script",
            script: Some(meta),
            status: ScriptRunStatus::Error,
            findings: Vec::new(),
            diagnostics: vec![ScriptDiagnostic {
                severity: "error".into(),
                message: e.to_string(),
                span: None,
            }],
            limits: LimitsEcho::from_limits(&limits),
        };
    }

    let ast = match engine.compile(script_source) {
        Ok(a) => a,
        Err(e) => {
            let mut res = ScriptRunResult::error_compile(e.to_string(), &limits);
            res.script = Some(meta);
            return res;
        }
    };

    let host_bin = BinaryHost::new(bin, options.static_relations);
    let timeout_duration = Duration::from_millis(limits.max_runtime_ms.max(1));

    // A live machine, if the caller asked for one. Launching costs a real
    // program load, so it happens only when requested -- a script that reads
    // the inventory should not pay for an emulator it never touches.
    #[cfg(feature = "emulator")]
    let machine = match (existing, options.machine) {
        (Some(machine), _) => Some(machine),
        (None, true) => match crate::api::machine::MachineHost::launch_recording(
            &binary.path,
            binary,
            options.record_interval,
        ) {
            Ok(machine) => Some(machine),
            Err(message) => {
                let mut res = ScriptRunResult::error_runtime(
                    format!("failed to initialize machine: {message}"),
                    &limits,
                );
                res.script = Some(meta);
                return res;
            }
        },
        (None, false) => None,
    };
    #[cfg(feature = "emulator")]
    crate::api::machine::register(&mut engine);

    let timed_out = Arc::new(AtomicBool::new(false));
    let deadline: Option<Instant> = Instant::now().checked_add(timeout_duration);
    let timed_out_for_progress = timed_out.clone();
    let halted_for_progress = halted.clone();
    engine.on_progress(move |_| {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out_for_progress.store(true, std::sync::atomic::Ordering::Relaxed);
            Some("script exceeded max_runtime_ms".into())
        } else if halted_for_progress
            .lock()
            .map(|h| h.is_some())
            .unwrap_or(true)
        {
            // An output limit was hit: stop the script rather than let it keep
            // running (and, with a machine, keep changing it) past a result
            // that is already truncated. The limit is reported once, below.
            Some("script stopped at an output limit".into())
        } else {
            None
        }
    });

    #[cfg(feature = "emulator")]
    struct DeadlineResetGuard(Option<crate::api::machine::MachineHost>);
    #[cfg(feature = "emulator")]
    impl Drop for DeadlineResetGuard {
        fn drop(&mut self) {
            if let Some(mut machine) = self.0.take() {
                machine.set_deadline(None);
            }
        }
    }

    #[cfg(feature = "emulator")]
    let mut machine = machine;
    #[cfg(feature = "emulator")]
    let _deadline_guard = machine.as_mut().map(|m| {
        m.set_deadline(deadline);
        DeadlineResetGuard(Some(m.clone()))
    });

    let mut scope = rhai::Scope::new();
    scope.push("binary", host_bin);
    #[cfg(feature = "emulator")]
    if let Some(machine) = machine {
        scope.push("machine", machine);
    }
    let eval_result = { engine.eval_ast_with_scope::<Dynamic>(&mut scope, &ast) };

    if timed_out.load(std::sync::atomic::Ordering::Relaxed)
        || deadline.is_some_and(|d| Instant::now() >= d)
        || eval_result
            .as_ref()
            .err()
            .is_some_and(|e| e.to_string().contains("max_runtime_ms"))
    {
        let mut result = ScriptRunResult::timeout(&limits);
        result.script = Some(meta);
        return result;
    }

    let mut diagnostics = Vec::new();
    match eval_result {
        Ok(_) => {}
        // Our own stop at an output limit; the limit itself is reported below.
        Err(e)
            if matches!(*e, rhai::EvalAltResult::ErrorTerminated(..))
                && halted.lock().map(|h| h.is_some()).unwrap_or(false) => {}
        Err(e) => diagnostics.push(ScriptDiagnostic {
            severity: "error".into(),
            message: e.to_string(),
            span: None,
        }),
    }

    if let Ok(g) = halted.lock() {
        if let Some(msg) = g.as_ref() {
            diagnostics.push(ScriptDiagnostic {
                severity: "error".into(),
                message: msg.clone(),
                span: None,
            });
        }
    }

    let findings_vec = findings.lock().map(|g| g.clone()).unwrap_or_default();

    let status = if diagnostics.is_empty() {
        ScriptRunStatus::Ok
    } else {
        ScriptRunStatus::Error
    };

    ScriptRunResult {
        schema_version: SCHEMA_VERSION,
        tool: "fission-script",
        script: Some(meta),
        status,
        findings: findings_vec,
        diagnostics,
        limits: LimitsEcho::from_limits(&limits),
    }
}
