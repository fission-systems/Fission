//! Phase-1 wasm feasibility probe. Throwaway: not part of the workspace.
//! Every step returns one JSON line; state lives in a thread-local so a host
//! can call steps one at a time and see which one traps.
use fission_emulator::core::{Emulator, RunOutcome};
use fission_loader::loader::LoadedBinary;
use serde_json::{Value, json};
use std::cell::RefCell;

const FIXTURE: &[u8] = include_bytes!("../../../../crates/fission-dir/testdata/ground_truth_fixture.elf");
const TARGET: &str = "sum_bytes";

#[derive(Default)]
struct State {
    binary: Option<LoadedBinary>,
    emu: Option<Emulator>,
    target: u64,
    buf: u64,
    bp: u64,
    ret: u64,
}

thread_local! { static ST: RefCell<State> = RefCell::new(State::default()); }

pub const STEPS: &[&str] = &[
    "load", "discover", "info", "list", "disasm", "decomp", "emu_create", "emu_setup",
    "emu_break", "emu_step", "emu_regs", "emu_mem", "emu_reverse_step", "emu_finish",
];

fn hex(v: u64) -> String { format!("0x{v:x}") }

pub fn step(name: &str) -> Value {
    let r = ST.with(|s| run(&mut s.borrow_mut(), name));
    match r {
        Ok(v) => json!({"step": name, "ok": true, "result": v}),
        Err(e) => json!({"step": name, "ok": false, "error": e}),
    }
}

fn run(s: &mut State, name: &str) -> Result<Value, String> {
    match name {
        "load" => {
            let b = LoadedBinary::from_bytes(FIXTURE.to_vec(), "ground_truth_fixture.elf".into())
                .map_err(|e| e.to_string())?;
            let out = json!({"format": b.format, "entry": hex(b.entry_point), "sections": b.sections.len(),
                "functions_before_discovery": b.functions.len()});
            s.binary = Some(b);
            Ok(out)
        }
        "discover" => {
            let b = s.binary.as_mut().ok_or("no binary")?;
            let r = fission_static::analysis::function_discovery::discover_functions_with_runtime(b);
            Ok(json!({"accepted": r.accepted_function_count, "decoded": r.decoded_instruction_count,
                "unsupported_runtime": r.unsupported_runtime, "functions": b.functions.len()}))
        }
        "info" => {
            let b = s.binary.as_ref().ok_or("no binary")?;
            let c = fission_loader::loader::function_view::canonical_view_counts(b);
            let arch = b.architecture.as_ref().map(|a| (a.processor.clone(), a.bitness));
            Ok(json!({"format": b.format, "arch": arch, "entry": hex(b.entry_point),
                "image_base": hex(b.image_base), "sections": b.sections.len(),
                "functions": c.functions, "imports": c.imports, "exports": c.exports}))
        }
        "list" => {
            let b = s.binary.as_ref().ok_or("no binary")?;
            let fs = fission_loader::loader::function_view::canonical_functions_sorted(b);
            let t = fs.iter().find(|f| f.name == TARGET).ok_or("target not listed")?;
            s.target = t.address;
            Ok(json!(fs.iter().map(|f| json!({"address": hex(f.address), "name": f.name, "size": f.size})).collect::<Vec<_>>()))
        }
        "disasm" => {
            let b = s.binary.as_ref().ok_or("no binary")?;
            let rows = fission_decompiler::disasm::disassemble_function(b, s.target)?;
            // Break on the third instruction: inside the function, past the prologue.
            s.bp = rows.get(2).map(|r| r.address).ok_or("short function")?;
            Ok(json!(rows.iter().map(|r| format!("{} {} {}", hex(r.address), r.bytes_hex, r.text)).collect::<Vec<_>>()))
        }
        "decomp" => {
            let b = s.binary.as_ref().ok_or("no binary")?;
            let b = b.without_scan_inferred_functions();
            let facts = fission_static::analysis::decomp::facts::FactStore::from_binary(&b);
            let cfg = fission_decompiler::RustSleighDecompileConfig::cli_defaults();
            let r = fission_decompiler::decompile_with_rust_sleigh_with_facts(&b, &facts, s.target, TARGET, &cfg, None, None)?;
            Ok(json!({"code": r.code, "fell_back": r.fell_back, "fallback_reason": r.fallback_reason}))
        }
        "emu_create" => {
            let b = LoadedBinary::from_bytes(FIXTURE.to_vec(), "ground_truth_fixture.elf".into())
                .map_err(|e| e.to_string())?;
            let mut state = fission_emulator::MachineState::new();
            let info = fission_emulator::os::linux::loader::load_elf(&mut state, &b).map_err(|e| e.to_string())?;
            let spec = b.load_spec().ok_or("no load spec")?.clone();
            let sleigh = fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
                .map_err(|e| e.to_string())?.into_iter().next().ok_or("no frontend")?;
            let arch = fission_emulator::ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&b))
                .map_err(|e| e.to_string())?;
            let mut emu = Emulator::new(state, b, sleigh, arch, Box::new(fission_emulator::LinuxEnv::new()))
                .map_err(|e| e.to_string())?.with_max_inst(Some(100_000)).with_ttd(1);
            emu.set_host_stdout_echo(false);
            emu.apply_linux_image(info).map_err(|e| e.to_string())?;
            let pc = emu.pc;
            s.emu = Some(emu);
            Ok(json!({"entry_pc": hex(pc), "language": spec.pair.language_id.as_str()}))
        }
        "emu_setup" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            let sp_name = emu.arch.sp_reg;
            let sp = emu.read_register_u64(sp_name).map_err(|e| e.to_string())?;
            let sp = (sp - 0x400) & !0xf;
            s.buf = sp + 0x100;
            let ram = emu.state.ram_space();
            emu.state.write_space(ram, s.buf, &[1, 2, 3, 4, 5]).map_err(|e| e.to_string())?;
            emu.write_register_u64(sp_name, sp - 8).map_err(|e| e.to_string())?;
            s.ret = emu.pc; // return to the entry point, where a breakpoint waits
            emu.set_call_frame(&[s.buf, 5], s.ret).map_err(|e| e.to_string())?;
            emu.pc = s.target;
            emu.commit_isa_mode();
            emu.record_ttd_snapshot();
            Ok(json!({"pc": hex(emu.pc), "sp": hex(sp - 8), "buf": hex(s.buf), "return_to": hex(s.ret)}))
        }
        "emu_break" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            emu.set_breakpoint(s.bp);
            let out = emu.resume().map_err(|e| e.to_string())?;
            Ok(json!({"breakpoint": hex(s.bp), "outcome": format!("{out:?}"), "pc": hex(emu.pc), "inst_count": emu.inst_count,
                "hit": matches!(out, RunOutcome::HitBreakpoint(a) if a == s.bp)}))
        }
        "emu_step" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            let before = emu.pc;
            let out = emu.step_instruction().map_err(|e| e.to_string())?;
            Ok(json!({"from": hex(before), "outcome": format!("{out:?}"), "pc": hex(emu.pc), "inst_count": emu.inst_count}))
        }
        "emu_regs" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            let regs = emu.debug_register_state();
            let map: serde_json::Map<String, Value> = regs.iter().map(|(n, v)| (n.to_string(), json!(hex(v)))).collect();
            Ok(json!({"pc": hex(regs.pc), "registers": map}))
        }
        "emu_mem" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            let ram = emu.state.ram_space();
            let bytes = emu.state.read_space_readonly(ram, s.buf, 8).map_err(|e| e.to_string())?;
            Ok(json!({"address": hex(s.buf), "bytes": bytes}))
        }
        "emu_reverse_step" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            let now = (emu.pc, emu.inst_count);
            emu.ttd_seek(now.1 - 1).map_err(|e| e.to_string())?;
            let back = (emu.pc, emu.inst_count);
            emu.ttd_seek(now.1).map_err(|e| e.to_string())?;
            Ok(json!({"at": [hex(now.0), now.1], "after_reverse": [hex(back.0), back.1], "after_forward_again": [hex(emu.pc), emu.inst_count],
                "returned_to_breakpoint": back.0 == s.bp}))
        }
        "emu_finish" => {
            let emu = s.emu.as_mut().ok_or("no emu")?;
            emu.clear_all_breakpoints();
            emu.set_breakpoint(s.ret);
            let out = emu.resume().map_err(|e| e.to_string())?;
            let rax = emu.read_register_u64("RAX").map_err(|e| e.to_string())?;
            Ok(json!({"outcome": format!("{out:?}"), "pc": hex(emu.pc), "RAX": rax, "expected_sum": 15, "inst_count": emu.inst_count}))
        }
        other => Err(format!("unknown step {other}")),
    }
}

// For hosts without WASI: call `probe_step(i)`, then read `probe_out_len()`
// bytes at `probe_out_ptr()`.
thread_local! { static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

#[unsafe(no_mangle)]
pub extern "C" fn probe_step(i: u32) -> u32 {
    let Some(name) = STEPS.get(i as usize) else { return 0 };
    let line = step(name).to_string();
    OUT.with(|o| *o.borrow_mut() = line.into_bytes());
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn probe_out_ptr() -> *const u8 { OUT.with(|o| o.borrow().as_ptr()) }
#[unsafe(no_mangle)]
pub extern "C" fn probe_out_len() -> u32 { OUT.with(|o| o.borrow().len() as u32) }
