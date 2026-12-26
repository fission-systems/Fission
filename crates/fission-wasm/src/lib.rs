//! Fission as a WebAssembly module: bytes in, JSON out.
//!
//! The module answers JSON requests with JSON responses. A request names an
//! `op`. The analysis ops (`load`, `info`, `list`, `disasm`, `decomp`,
//! `verify`) answer
//! with the payload the matching `fission_cli ... --json` command prints. The
//! `emu.*` ops drive an emulator debug session and answer with the objects a
//! `fission_cli debug --emulator session` prints. `patch`, `patches`,
//! `unpatch`, `reset` and `export` patch the loaded bytes in memory with
//! `fission_cli patch`'s checks, and the `db.*` ops edit the analysis
//! project with `fission_cli db`'s own implementation
//! ([`fission_cli::cli::oneshot::embed::Workspace`]). Nothing is read from or
//! written to a filesystem: the resources a run needs are compiled in and
//! served from memory, and so is the SLEIGH runtime cache the CLI keeps on
//! disk. The host needs to provide no preopened directory.
//!
//! `load` first runs the CLI's resource check
//! ([`fission_core::resource_roots::require_runtime_resources`]): a missing or
//! damaged resource is an error answer, not an analysis that silently lacks
//! it.
//!
//! The ABI is five C functions over linear memory (see README.md):
//! `fission_alloc`, `fission_free`, `fission_call`, `fission_response_ptr`,
//! `fission_response_len`. [`handle`] is the same entry point for Rust
//! callers and native tests.

// init() sets process environment variables and relies on a single-threaded
// WASI module. Do not silently build an atomics-enabled variant.
#[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
compile_error!("fission-wasm requires a single-threaded wasm32 target");

use std::cell::RefCell;
use std::sync::{Arc, Once};

use fission_cli::cli::oneshot::embed::{DbCommand, Program, Workspace};
use fission_dynamic::debug::EmulatorBackend;
use fission_dynamic::debug::emulator_backend::EMULATED_THREAD_ID;
use fission_dynamic::debug::session_json::{
    backtrace_payload, drain_events, execution_progress, maps_payload, memory_breakpoint_json,
    output_payload, read_payload, registers_json, remove_memory_breakpoint_json,
    reverse_continue_json, session_state_json,
};
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types::MemoryBpKind;
use fission_loader::loader::LoadedBinary;
use serde_json::{Value, json};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}

pub use embedded::PROCESSORS;

/// Where the embedded SLEIGH specs are mounted.
pub const SLEIGH_SPEC_ROOT: &str = "/fission/sleigh-specs";
/// The writable in-memory directory every cache is kept under.
pub const CACHE_ROOT: &str = "/fission/cache";

/// Instructions between time-travel snapshots when `emu.create` does not
/// say: the CLI's `--record-interval` default.
const DEFAULT_RECORD_INTERVAL: u64 = 64;

/// Mount the embedded SLEIGH specs and the caches, and point the spec and
/// cache lookups at them.
///
/// The Ghidra data needs no mount: `fission-core` compiles it in and reads
/// it in place (`GhidraData::Embedded`), as the CLI does when nothing names
/// another copy.
///
/// Runs once, before anything reads a resource root: the roots are resolved
/// from these variables and cached on first use.
pub fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        fission_core::resource_fs::mount_files(SLEIGH_SPEC_ROOT, sleigh_spec_files());
        fission_core::resource_fs::mount_writable(CACHE_ROOT);
        let vars = [
            ("FISSION_SLEIGH_SPEC_DIR", SLEIGH_SPEC_ROOT.to_string()),
            ("FISSION_SLEIGH_CACHE_DIR", format!("{CACHE_ROOT}/sleigh")),
            ("XDG_CACHE_HOME", format!("{CACHE_ROOT}/xdg")),
        ];
        for (name, value) in vars {
            // SAFETY: called once, before this module reads any variable and
            // before anything it runs could start a thread (a wasm32-wasip1
            // module has one thread).
            unsafe { std::env::set_var(name, value) };
        }
    });
}

/// The spec files a run of the embedded processors reads, from the spec
/// archive compiled into the module: the language manifest, the digest
/// manifest, every `.ldefs` (the language index scans them all) and each
/// embedded processor's language directory. The `.sla` images are compiled
/// from these on first use, in memory, as the CLI compiles them.
fn sleigh_spec_files() -> Vec<(String, Arc<[u8]>)> {
    // The archive is checked against its id; a failure is a damaged build.
    let files = fission_sleigh_specs::files().expect("the embedded SLEIGH spec archive reads back");
    files
        .into_iter()
        .filter(|(name, _)| {
            let mut parts = name.split('/');
            match (parts.next(), parts.next()) {
                (Some("languages"), Some(processor)) => {
                    name.ends_with(".ldefs") || PROCESSORS.contains(&processor)
                }
                _ => true,
            }
        })
        .map(|(name, bytes)| (name, Arc::<[u8]>::from(bytes)))
        .collect()
}

/// What one module instance holds between calls.
#[derive(Default)]
struct State {
    /// The binary `load` read, its patches, its project and the analysed
    /// program.
    workspace: Option<Workspace>,
    /// The emulator session `emu.create` launched.
    session: Option<EmulatorBackend>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
    static RESPONSE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Answer one request. `data` carries the binary for `load` and is ignored
/// by every other op.
///
/// The answer is `{"status": "ok", "result": ...}` (plus `"events"` when an
/// emulator op raised any), or `{"status": "error", "error": "..."}`.
pub fn handle(request: &str, data: &[u8]) -> Value {
    let outcome = serde_json::from_str::<Value>(request)
        .map_err(|e| format!("request is not JSON: {e}"))
        .and_then(|request| STATE.with(|state| dispatch(&mut state.borrow_mut(), &request, data)));
    match outcome {
        Ok((result, events)) => {
            let mut response = json!({ "status": "ok", "result": result });
            if !events.is_empty() {
                response["events"] = Value::Array(events);
            }
            response
        }
        Err(error) => json!({ "status": "error", "error": error }),
    }
}

type Outcome = Result<(Value, Vec<Value>), String>;

fn dispatch(state: &mut State, request: &Value, data: &[u8]) -> Outcome {
    let op = request["op"].as_str().ok_or("request names no `op`")?;
    match op {
        "load" => {
            // Defer archive decompression and mounting until a valid `load` request arrives.
            init();
            // A new load replaces the old one whether or not it succeeds: a
            // failed load must not leave `list`/`decomp` answering for the
            // binary loaded before it, nor its emulator session running.
            *state = State::default();
            // The CLI checks this before every command that loads a binary;
            // a resource that is missing or fails its digest check (or a
            // no-return list that cannot be loaded) would otherwise change
            // the analysis with nothing but a log line.
            fission_core::resource_roots::require_runtime_resources().map_err(|e| e.to_string())?;
            let name = request["name"].as_str().unwrap_or("input").to_string();
            let workspace = Workspace::load(data.to_vec(), &name).map_err(|e| format!("{e:#}"))?;
            let info = workspace.program().info().map_err(|e| e.to_string())?;
            state.workspace = Some(workspace);
            Ok((info, Vec::new()))
        }
        "patch" => {
            let address = address(request, "address")?;
            let bytes = match request.get("bytes") {
                None => None,
                Some(hex) => Some(
                    hex.as_str()
                        .ok_or("`bytes` must be a hex string")?
                        .to_string(),
                ),
            };
            let nop = match request.get("nop") {
                None => None,
                Some(count) => Some(count.as_u64().ok_or("`nop` must be a number")? as usize),
            };
            if bytes.is_some() && nop.is_some() {
                // The command line refuses `--bytes` with `--nop` too.
                return Err("give `bytes` or `nop`, not both".into());
            }
            let mut result = workspace_mut(state)?
                .patch(address, bytes, nop)
                .map_err(|e| format!("{e:#}"))?;
            result["emulator_session_closed"] = json!(state.session.take().is_some());
            Ok((result, Vec::new()))
        }
        "patches" => Ok((workspace(state)?.patches(), Vec::new())),
        "unpatch" | "reset" => {
            let workspace = workspace_mut(state)?;
            let mut result = if op == "reset" {
                workspace.reset()
            } else {
                let index = match request.get("index") {
                    None => None,
                    Some(index) => Some(index.as_u64().ok_or("`index` must be a number")? as usize),
                };
                workspace.unpatch(index)
            }
            .map_err(|e| format!("{e:#}"))?;
            result["emulator_session_closed"] = json!(state.session.take().is_some());
            Ok((result, Vec::new()))
        }
        "export" => Ok((workspace(state)?.export(), Vec::new())),
        "db.show" => Ok((
            workspace(state)?.db_show().map_err(|e| e.to_string())?,
            Vec::new(),
        )),
        "db.history" => Ok((
            workspace(state)?.db_history().map_err(|e| e.to_string())?,
            Vec::new(),
        )),
        "db.export" => Ok((
            workspace(state)?.db_export().map_err(|e| e.to_string())?,
            Vec::new(),
        )),
        "db.import" => {
            let text = request["text"]
                .as_str()
                .ok_or("`text` must be the project file's text")?;
            let result = workspace_mut(state)?
                .db_import(text.as_bytes())
                .map_err(|e| format!("{e:#}"))?;
            Ok((result, Vec::new()))
        }
        op if op.starts_with("db.") => {
            let command = db_command(op, request)?;
            let result = workspace_mut(state)?
                .db_edit(command)
                .map_err(|e| format!("{e:#}"))?;
            Ok((result, Vec::new()))
        }
        "info" => Ok((
            program(state)?.info().map_err(|e| e.to_string())?,
            Vec::new(),
        )),
        "list" => Ok((program(state)?.list(), Vec::new())),
        "disasm" => {
            let address = address(request, "address")?;
            let count = request["count"].as_u64().unwrap_or(16) as usize;
            let rows = program(state)?
                .disasm(address, count)
                .map_err(|e| e.to_string())?;
            Ok((rows, Vec::new()))
        }
        "decomp" => {
            let address = address(request, "address")?;
            let rows = program(state)?.decomp(address).map_err(|e| e.to_string())?;
            Ok((rows, Vec::new()))
        }
        "verify" => {
            let address = address(request, "address")?;
            let flags = verify_flags(request)?;
            let report = program(state)?
                .verify(address, &flags)
                .map_err(|e| format!("{e:#}"))?;
            Ok((report, Vec::new()))
        }
        "emu.create" => {
            // The file as it is now: a patch made before this runs here.
            let workspace = workspace(state)?;
            let name = workspace.name();
            let binary = LoadedBinary::from_bytes(workspace.bytes().to_vec(), name.to_string())
                .map_err(|e| format!("failed to parse binary `{name}`: {e}"))?;
            let args: Vec<String> = request["args"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            // Standard input as hex; absent keeps the default, empty is
            // immediate end-of-file.
            let stdin = match request.get("stdin") {
                None | Some(Value::Null) => None,
                Some(value) => Some(hex_bytes(
                    value.as_str().ok_or("`stdin` must be a hex string")?,
                )?),
            };
            let mut backend = EmulatorBackend::new();
            backend.set_stdin(stdin);
            // Recording is on unless asked off: `emu.reverse_step` needs it.
            let interval = request["record_interval"]
                .as_u64()
                .unwrap_or(DEFAULT_RECORD_INTERVAL);
            backend.set_ttd_recording(interval);
            backend
                .launch_loaded(binary, &args)
                .map_err(|e| e.to_string())?;
            let mut result = session_state_json(&mut backend, EMULATED_THREAD_ID);
            result["action"] = json!("create");
            let (events, _) = drain_events(&mut backend);
            state.session = Some(backend);
            Ok((result, events))
        }
        op if op.starts_with("emu.") => {
            let backend = state
                .session
                .as_mut()
                .ok_or("no emulator session; send `emu.create` first")?;
            let result = emulator_op(backend, op, request).map_err(|e| format!("{e:#}"));
            // What happened during the op is reported even when it failed.
            let (events, _) = drain_events(backend);
            Ok((result?, events))
        }
        other => Err(format!("unknown op `{other}`")),
    }
}

fn emulator_op(backend: &mut EmulatorBackend, op: &str, request: &Value) -> Result<Value, String> {
    let thread = EMULATED_THREAD_ID;
    let fission = |e: fission_core::FissionError| e.to_string();
    Ok(match op {
        "emu.set_breakpoint" => {
            let address = address(request, "address")?;
            backend.set_sw_breakpoint(address).map_err(fission)?;
            json!({ "action": "set_breakpoint", "address": format!("0x{address:x}") })
        }
        "emu.remove_breakpoint" => {
            let address = address(request, "address")?;
            backend.remove_sw_breakpoint(address).map_err(fission)?;
            json!({ "action": "remove_breakpoint", "address": format!("0x{address:x}") })
        }
        "emu.step" => {
            backend.single_step().map_err(fission)?;
            execution_progress(backend, thread, "step").map_err(fission)?
        }
        "emu.step_over" => {
            backend.step_over().map_err(fission)?;
            execution_progress(backend, thread, "step_over").map_err(fission)?
        }
        "emu.continue" => {
            run_bounded(backend, request, |b| b.continue_execution())?;
            execution_progress(backend, thread, "continue").map_err(fission)?
        }
        "emu.run_until" => {
            // `continue` with a breakpoint that lasts one run: one the caller
            // set at the same address stays.
            let address = address(request, "address")?;
            let temporary = backend
                .emulator
                .as_ref()
                .is_some_and(|emu| !emu.has_breakpoint(address));
            if temporary {
                backend.set_sw_breakpoint(address).map_err(fission)?;
            }
            let ran = run_bounded(backend, request, |b| b.continue_execution());
            if temporary {
                backend.remove_sw_breakpoint(address).map_err(fission)?;
            }
            ran?;
            execution_progress(backend, thread, "run_until").map_err(fission)?
        }
        "emu.reverse_step" => {
            let now = backend
                .execution_step()
                .ok_or("this backend does not count execution steps")?;
            if now == 0 {
                return Err("already at the first instruction; there is no step before it".into());
            }
            backend.seek_step(now - 1).map_err(fission)?;
            execution_progress(backend, thread, "back_step").map_err(fission)?
        }
        "emu.seek" => {
            let step = request["step"].as_u64().ok_or("`step` must be a number")?;
            backend.seek_step(step).map_err(fission)?;
            execution_progress(backend, thread, "seek").map_err(fission)?
        }
        "emu.read_regs" => {
            let registers = backend.fetch_registers(thread).map_err(fission)?;
            json!({ "action": "regs", "registers": registers_json(&registers) })
        }
        "emu.read_mem" => {
            let address = address(request, "address")?;
            let size = request["size"].as_u64().ok_or("`size` must be a number")?;
            // A size that does not fit `usize` is over the cap on any target.
            let size = usize::try_from(size).unwrap_or(usize::MAX);
            let partial = match request.get("partial") {
                None | Some(Value::Null) => false,
                Some(value) => value.as_bool().ok_or("`partial` must be true or false")?,
            };
            read_payload(backend, address, size, partial).map_err(fission)?
        }
        "emu.backtrace" => backtrace_payload(backend).map_err(fission)?,
        "emu.output" => output_payload(backend).map_err(fission)?,
        "emu.maps" => maps_payload(backend).map_err(fission)?,
        "emu.set_watchpoint" => {
            let address = address(request, "address")?;
            let size = request["size"].as_u64().ok_or("`size` must be a number")?;
            let size = usize::try_from(size).map_err(|_| "`size` is too large".to_string())?;
            let kind = match request.get("kind").map(|k| k.as_str()) {
                None | Some(Some("write")) => MemoryBpKind::Write,
                Some(Some("read")) => MemoryBpKind::Read,
                Some(Some("access")) => MemoryBpKind::Access,
                Some(_) => return Err("`kind` must be \"write\", \"read\" or \"access\"".into()),
            };
            backend
                .set_memory_breakpoint(address, size, kind)
                .map_err(fission)?;
            memory_breakpoint_json(address, size, kind)
        }
        "emu.remove_watchpoint" => {
            let address = address(request, "address")?;
            backend.remove_memory_breakpoint(address).map_err(fission)?;
            remove_memory_breakpoint_json(address)
        }
        "emu.step_out" => {
            run_bounded(backend, request, |b| b.step_out())?;
            execution_progress(backend, thread, "step_out").map_err(fission)?
        }
        "emu.reverse_continue" => {
            // Not `run_bounded`: the search replays recorded history under
            // its own instruction budget (the session's forward `max_inst`
            // does not apply), so `budget` goes to the search itself.
            let budget = match request.get("budget") {
                None | Some(Value::Null) => None,
                Some(value) => Some(value.as_u64().ok_or("`budget` must be a number")?),
            };
            let outcome = backend.reverse_continue_within(budget).map_err(fission)?;
            reverse_continue_json(backend, thread, &outcome).map_err(fission)?
        }
        "emu.set_reg" => {
            let name = request["name"].as_str().ok_or("request has no `name`")?;
            let value = address(request, "value")?;
            let mut registers = backend.fetch_registers(thread).map_err(fission)?;
            if registers.get(name).is_none() {
                return Err(format!("this machine has no register {name}"));
            }
            registers.set(name, value);
            backend.set_registers(thread, &registers).map_err(fission)?;
            json!({ "action": "set_reg", "name": name, "value": format!("0x{value:x}") })
        }
        "emu.write_mem" => {
            let address = address(request, "address")?;
            let hex = request["bytes"]
                .as_str()
                .ok_or("`bytes` must be a hex string")?;
            let bytes = hex_bytes(hex)?;
            backend.write_memory(address, &bytes).map_err(fission)?;
            json!({ "action": "write", "address": format!("0x{address:x}"), "size": bytes.len() })
        }
        "emu.state" => session_state_json(backend, thread),
        other => return Err(format!("unknown op `{other}`")),
    })
}

/// The `verify` request's optional fields as the command's flags: `tier`
/// (`concrete`, `ground-truth`, `symbolic`, `all`), `runs`, `seed`,
/// `max_inst` and `name`. The command line parses them, so its defaults and
/// its checks apply.
fn verify_flags(request: &Value) -> Result<Vec<String>, String> {
    let mut flags = Vec::new();
    if let Some(tier) = request.get("tier") {
        let tier = tier.as_str().ok_or("`tier` must be a string")?;
        flags.extend(["--tier".to_string(), tier.to_string()]);
    }
    for (field, flag) in [
        ("runs", "--runs"),
        ("seed", "--seed"),
        ("max_inst", "--max-inst"),
    ] {
        if let Some(value) = request.get(field) {
            let value = value
                .as_u64()
                .ok_or_else(|| format!("`{field}` must be a number"))?;
            flags.extend([flag.to_string(), value.to_string()]);
        }
    }
    if let Some(name) = request.get("name") {
        let name = name.as_str().ok_or("`name` must be a string")?;
        flags.push(format!("--name={name}"));
    }
    Ok(flags)
}

/// Run the machine with the request's optional `budget`: at most that many
/// instructions for this run, after which it stops with the stop reason
/// `instruction-budget`. A session limit that comes sooner still applies,
/// and it is back in place afterwards (there is none by default). Without a budget a program that never stops would
/// hold the module's only thread.
fn run_bounded(
    backend: &mut EmulatorBackend,
    request: &Value,
    run: impl FnOnce(&mut EmulatorBackend) -> Result<(), fission_core::FissionError>,
) -> Result<(), String> {
    let budget = match request.get("budget") {
        None => None,
        Some(value) => Some(value.as_u64().ok_or("`budget` must be a number")?),
    };
    let saved = backend.emulator.as_ref().and_then(|emu| emu.max_inst);
    if let (Some(budget), Some(emu)) = (budget, backend.emulator.as_mut()) {
        // The nearer of the two limits: a budget never lifts one the session
        // already has.
        let this_run = emu.inst_count.saturating_add(budget);
        emu.max_inst = Some(saved.map_or(this_run, |limit| limit.min(this_run)));
    }
    let ran = run(backend);
    if budget.is_some()
        && let Some(emu) = backend.emulator.as_mut()
    {
        emu.max_inst = saved;
    }
    ran.map_err(|e| e.to_string())
}

/// `"01 02 0a"` or `"01020a"`.
fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(format!("odd number of hex digits in {text:?}"));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&digits[i..i + 2], 16)
                .map_err(|_| format!("not a hex byte string: {text:?}"))
        })
        .collect()
}

fn workspace(state: &State) -> Result<&Workspace, String> {
    state
        .workspace
        .as_ref()
        .ok_or_else(|| "no binary loaded; send `load` first".to_string())
}

fn workspace_mut(state: &mut State) -> Result<&mut Workspace, String> {
    state
        .workspace
        .as_mut()
        .ok_or_else(|| "no binary loaded; send `load` first".to_string())
}

fn program(state: &State) -> Result<&Program, String> {
    Ok(workspace(state)?.program())
}

/// A `db.<edit>` request as the `fission_cli db <edit>` command it names.
/// The ops are the subcommands' names (`db.name`, `db.rm-name`, ...) and
/// the fields their arguments; `db.watch` takes `size` (default 1), `read`
/// and `no_write`, as `--size`, `--read` and `--no-write`.
fn db_command(op: &str, request: &Value) -> Result<DbCommand, String> {
    let text = |field: &str| -> Result<String, String> {
        request[field]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("request has no `{field}` string"))
    };
    let flag = |field: &str| -> Result<bool, String> {
        match request.get(field) {
            None => Ok(false),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| format!("`{field}` must be true or false")),
        }
    };
    let addr = || address(request, "address");
    Ok(match op {
        "db.name" => DbCommand::Name {
            addr: addr()?,
            name: text("name")?,
        },
        "db.rm-name" => DbCommand::RmName { addr: addr()? },
        "db.sig" => DbCommand::Sig {
            addr: addr()?,
            signature: text("signature")?,
        },
        "db.rm-sig" => DbCommand::RmSig { addr: addr()? },
        "db.note" => DbCommand::Note {
            addr: addr()?,
            text: text("text")?,
        },
        "db.rm-note" => DbCommand::RmNote { addr: addr()? },
        "db.bp" => DbCommand::Bp { addr: addr()? },
        "db.rm-bp" => DbCommand::RmBp { addr: addr()? },
        "db.watch" => DbCommand::Watch {
            addr: addr()?,
            size: match request.get("size") {
                None => 1,
                Some(size) => size.as_u64().ok_or("`size` must be a number")?,
            },
            read: flag("read")?,
            no_write: flag("no_write")?,
        },
        "db.rm-watch" => DbCommand::RmWatch { addr: addr()? },
        "db.undo" => DbCommand::Undo,
        "db.redo" => DbCommand::Redo,
        other => return Err(format!("unknown op `{other}`")),
    })
}

/// An address given as a number or as a `0x` hex string.
fn address(request: &Value, field: &str) -> Result<u64, String> {
    match &request[field] {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("`{field}` is not an address")),
        Value::String(s) => {
            let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
            match digits {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => s.parse(),
            }
            .map_err(|_| format!("`{field}` is not an address: {s:?}"))
        }
        _ => Err(format!("request has no `{field}`")),
    }
}

// ── C ABI ────────────────────────────────────────────────────────────────────

/// Allocate `len` bytes in the module's memory for the host to write a
/// request or a binary into. Free with [`fission_free`].
#[unsafe(no_mangle)]
pub extern "C" fn fission_alloc(len: usize) -> *mut u8 {
    let mut buffer = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(len.max(1)));
    buffer.as_mut_ptr()
}

/// Free a buffer [`fission_alloc`] returned, with the length it was asked for.
///
/// # Safety
/// `ptr` must come from `fission_alloc(len)` and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fission_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        // SAFETY: per the contract above, `ptr` owns a `len.max(1)` capacity.
        drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
    }
}

/// Answer the UTF-8 JSON request at `request_ptr` (`data` is the binary for
/// `load`; pass a null pointer and 0 otherwise). Returns 0 when the answer's
/// status is `ok`, 1 when it is `error`; the answer itself is at
/// [`fission_response_ptr`] for [`fission_response_len`] bytes until the
/// next call.
///
/// # Safety
/// Each pointer must address that many initialised bytes (or be null with a
/// length of 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fission_call(
    request_ptr: *const u8,
    request_len: usize,
    data_ptr: *const u8,
    data_len: usize,
) -> u32 {
    let request_bytes: &[u8] = if request_ptr.is_null() || request_len == 0 {
        &[]
    } else {
        // SAFETY: per the contract above, `request_ptr` addresses
        // `request_len` initialised bytes (`u8` has alignment 1); the null and
        // zero-length cases are handled by the branch. The slice is only used
        // inside this call, so it gets the lifetime of this frame, not
        // `'static`.
        unsafe { std::slice::from_raw_parts(request_ptr, request_len) }
    };
    let data_bytes: &[u8] = if data_ptr.is_null() || data_len == 0 {
        &[]
    } else {
        // SAFETY: as for `request_bytes`, with `data_ptr` and `data_len`.
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let response = match std::str::from_utf8(request_bytes) {
        Ok(request) => handle(request, data_bytes),
        Err(e) => json!({ "status": "error", "error": format!("request is not UTF-8: {e}") }),
    };
    let failed = response["status"] != "ok";
    RESPONSE.with(|slot| *slot.borrow_mut() = response.to_string().into_bytes());
    u32::from(failed)
}

/// Where the last answer starts.
#[unsafe(no_mangle)]
pub extern "C" fn fission_response_ptr() -> *const u8 {
    RESPONSE.with(|slot| slot.borrow().as_ptr())
}

/// How long the last answer is, in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn fission_response_len() -> usize {
    RESPONSE.with(|slot| slot.borrow().len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_limit() -> Option<u64> {
        STATE.with(|state| {
            let state = state.borrow();
            let emu = state.session.as_ref()?.emulator.as_ref()?;
            emu.max_inst
        })
    }

    /// A budget never lifts a limit the session already has: with the
    /// session's limit 2 instructions away, a budget of 10 still stops at 2,
    /// and the session's limit is unchanged afterwards. No op sets a session
    /// limit, so only this test reaches the case.
    #[test]
    fn a_budget_does_not_lift_the_sessions_own_limit() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-dir/fixtures/ground_truth_fixture.elf");
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        assert_eq!(
            handle(r#"{"op": "load", "name": "fixture.elf"}"#, &bytes)["status"],
            "ok"
        );
        assert_eq!(handle(r#"{"op": "emu.create"}"#, &[])["status"], "ok");
        let limit = STATE.with(|state| {
            let mut state = state.borrow_mut();
            let emu = state.session.as_mut().unwrap().emulator.as_mut().unwrap();
            emu.max_inst = Some(emu.inst_count + 2);
            emu.max_inst
        });

        let ran = handle(r#"{"op": "emu.continue", "budget": 10}"#, &[]);
        assert_eq!(ran["result"]["stop"], "instruction-budget", "{ran}");
        assert_eq!(ran["result"]["step"], 2, "{ran}");
        assert_eq!(session_limit(), limit);
    }
}
