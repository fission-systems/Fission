//! L3 bounded concrete differential equivalence runner (`sast --verify-equiv`).
//!
//! Uses `fission-emulator` to execute each matched binary function on the same
//! concrete scalar inputs evaluated by `fission_static::analysis::sast::equiv`.
//! Never fabricates a proof: unsupported constructs, faults, and instruction
//! budgets remain explicit `unknown` outcomes.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use fission_emulator::{ArchInfo, Emulator, LinuxEnv, OsEnvironment, RunOutcome, WindowsEnv};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_static::analysis::sast::equiv::{
    DEFAULT_SOURCE_STEP_BUDGET, EquivalenceReport, EvalOutcome, FunctionEquivalenceResult,
    eval_source_function, generate_test_vectors, judge_runs,
};
use fission_static::analysis::sast::ir::{Function, Unit};
use fission_static::analysis::sast::matcher::FunctionMatchReport;

/// Default instruction budget per concrete emulator call.
const DEFAULT_EMU_MAX_INST: u64 = 10_000;
/// Unmapped sentinel return address aligned cleanly within 32-bit and 64-bit
/// guest address spaces.
const RETURN_SENTINEL_32: u64 = 0xDEAD_BEE0;
const RETURN_SENTINEL_64: u64 = 0x0000_7FFF_DEAD_BEE0;

pub(crate) fn verify_equivalence(
    binary: &LoadedBinary,
    source_units: &[Unit],
    matches: &FunctionMatchReport,
) -> Result<EquivalenceReport> {
    let mut source_by_key: BTreeMap<(&str, &str), &Function> = BTreeMap::new();
    for unit in source_units {
        for function in &unit.functions {
            source_by_key.insert((unit.path.as_str(), function.name.as_str()), function);
        }
    }

    let mut results = Vec::new();
    for m in &matches.matched {
        let Some(&func) = source_by_key.get(&(m.source_file.as_str(), m.source_name.as_str()))
        else {
            continue;
        };
        let Some(entry_addr) = parse_hex_addr(&m.binary_address) else {
            results.push(FunctionEquivalenceResult {
                source_file: m.source_file.clone(),
                source_name: m.source_name.clone(),
                binary_address: m.binary_address.clone(),
                verdict: fission_static::analysis::sast::equiv::EquivVerdict::Unknown,
                checked_runs: 0,
                total_vectors: 0,
                reason: Some("invalid_binary_address".to_string()),
                counterexample: None,
            });
            continue;
        };
        let vectors = generate_test_vectors(func.params.len());
        if vectors.is_empty() {
            results.push(FunctionEquivalenceResult {
                source_file: m.source_file.clone(),
                source_name: m.source_name.clone(),
                binary_address: m.binary_address.clone(),
                verdict: fission_static::analysis::sast::equiv::EquivVerdict::Unknown,
                checked_runs: 0,
                total_vectors: 0,
                reason: Some("too_many_parameters".to_string()),
                counterexample: None,
            });
            continue;
        }

        let mut runs = Vec::with_capacity(vectors.len());
        let mut skip_binary = false;
        for inputs in vectors {
            let src_outcome = eval_source_function(func, &inputs, DEFAULT_SOURCE_STEP_BUDGET);
            if let EvalOutcome::Unsupported { .. } = &src_outcome {
                runs.push((
                    inputs,
                    src_outcome,
                    EvalOutcome::Unsupported {
                        reason: "skipped_after_source_unsupported".to_string(),
                    },
                ));
                skip_binary = true;
                break;
            }
            let bin_outcome = if skip_binary {
                EvalOutcome::Unsupported {
                    reason: "skipped".to_string(),
                }
            } else {
                run_binary_call(binary, entry_addr, &inputs, func.return_type.as_deref())
            };
            runs.push((inputs, src_outcome, bin_outcome));
        }

        results.push(judge_runs(
            m.source_file.clone(),
            m.source_name.clone(),
            m.binary_address.clone(),
            &runs,
        ));
    }

    Ok(EquivalenceReport::from_results(results))
}

fn run_binary_call(
    binary: &LoadedBinary,
    entry_addr: u64,
    args: &[i64],
    return_type: Option<&str>,
) -> EvalOutcome {
    let mut emu = match build_fresh_emulator(binary) {
        Ok(emu) => emu,
        Err(error) => {
            return EvalOutcome::Unsupported {
                reason: format!("emulator_init:{error}"),
            };
        }
    };
    let return_to = if emu.arch.pointer_size <= 4 {
        RETURN_SENTINEL_32
    } else {
        RETURN_SENTINEL_64
    };
    let raw_args: Vec<u64> = args.iter().map(|v| *v as u64).collect();
    // Reserve writable headroom below the initial top-of-stack address
    // (`load_elf_with_args` leaves SP at the exclusive end of the mapped stack
    // region) and keep the return-address slot inside the mapped page.
    let ptr_size = u64::from(emu.arch.pointer_size).clamp(1, 8);
    if let Ok(sp) = emu.read_register_u64(emu.arch.sp_reg) {
        let reserved = sp.wrapping_sub(0x100) & !0xfu64;
        let entry_sp = if emu.arch.cc.return_addr_reg().is_none() {
            reserved.wrapping_sub(ptr_size)
        } else {
            reserved
        };
        let _ = emu.write_register_u64(emu.arch.sp_reg, entry_sp);
    }
    if let Err(error) = emu.set_call_frame(&raw_args, return_to) {
        return EvalOutcome::Unsupported {
            reason: format!("call_frame:{error}"),
        };
    }
    emu.pc = entry_addr;
    emu.set_host_stdout_echo(false);
    match emu.run_until_pc(return_to) {
        Ok(RunOutcome::Returned) => {
            if is_void_return(return_type) {
                return EvalOutcome::Void;
            }
            let reg = emu.arch.cc.return_reg();
            match emu.read_register_u64(reg) {
                Ok(raw) => EvalOutcome::Value {
                    value: normalize_return_value(raw, return_type),
                },
                Err(error) => EvalOutcome::Fault {
                    reason: format!("read_return:{error}"),
                },
            }
        }
        Ok(RunOutcome::HitBudget) => EvalOutcome::StepLimit,
        Ok(other) => EvalOutcome::Fault {
            reason: format!("outcome:{other:?}"),
        },
        Err(error) => EvalOutcome::Fault {
            reason: format!("exec:{error}"),
        },
    }
}

fn build_fresh_emulator(binary: &LoadedBinary) -> Result<Emulator> {
    let load_spec = binary
        .load_spec()
        .context("binary lacks load_spec for equivalence check")?;
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = ArchInfo::from_language_id(lang_id, Some(binary))
        .with_context(|| format!("unsupported architecture: {lang_id}"))?;
    let sleigh = RuntimeSleighFrontend::new_for_load_spec(load_spec)
        .context("failed to build SLEIGH frontend")?;
    let mut state = fission_emulator::MachineState::new();

    let os: Box<dyn OsEnvironment> = match binary.format.as_str() {
        "PE" => {
            let pe_args = fission_emulator::os::windows::PeProcessArgs::default();
            let _ = fission_emulator::os::windows::loader::load_pe_with_args(
                &mut state, binary, &pe_args,
            )?;
            Box::new(WindowsEnv::new())
        }
        "ELF" | "ELF64" => {
            let process_args = fission_emulator::os::linux::ProcessArgs::default();
            let _ = fission_emulator::os::linux::loader::load_elf_with_args(
                &mut state,
                binary,
                &process_args,
            )?;
            Box::new(LinuxEnv::new())
        }
        fmt if fission_emulator::os::is_flat_image_format(fmt) => {
            fission_emulator::loader::map_binary_to_state(&mut state, binary)?;
            Box::new(fission_emulator::os::BareMetalEnv::new())
        }
        fmt => anyhow::bail!("unsupported binary format: {fmt}"),
    };

    Emulator::new(state, binary.clone(), sleigh, arch, os).map(|emu| {
        emu.with_max_inst(Some(DEFAULT_EMU_MAX_INST))
            .with_host_stdin(false)
    })
}

fn parse_hex_addr(text: &str) -> Option<u64> {
    let stripped = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(stripped, 16).ok()
}

fn is_void_return(return_type: Option<&str>) -> bool {
    return_type
        .map(str::trim)
        .is_some_and(|ty| ty == "void" || ty == "()")
}

/// Normalize the raw ABI return register according to the declared source
/// return type so 32-bit signed returns (e.g. C `int` `-1` returned in `eax`)
/// compare cleanly against `i64`.
fn normalize_return_value(raw: u64, return_type: Option<&str>) -> i64 {
    let ty = return_type.map(str::trim).unwrap_or("");
    let compact = ty.replace(' ', "");
    match compact.as_str() {
        "int" | "signedint" | "signed" | "int32_t" | "i32" => (raw as i32) as i64,
        "unsignedint" | "unsigned" | "uint32_t" | "u32" => (raw as u32) as i64,
        "short" | "shortint" | "int16_t" | "i16" => (raw as i16) as i64,
        "unsignedshort" | "uint16_t" | "u16" => (raw as u16) as i64,
        "signedchar" | "int8_t" | "i8" => (raw as i8) as i64,
        "unsignedchar" | "uint8_t" | "u8" | "bool" | "_Bool" => (raw as u8) as i64,
        _ => raw as i64,
    }
}
