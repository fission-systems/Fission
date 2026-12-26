// SPDX-License-Identifier: Apache-2.0
//! Check the oracle itself (#1684, second half).
//!
//! Every `verify` verdict trusts `fission-emulator` to say what the machine
//! code does. This runs the same lifted p-code a second way, with
//! [`crate::metamorphic::run_pcode_tiny_model`] -- a small interpreter that
//! shares no code with the emulator's -- from exactly the state the emulator
//! starts from, and compares what each leaves behind:
//!
//! - every general-purpose register (return value, stack pointer,
//!   callee-saved registers) when the function returns, and
//! - every byte stored during the run.
//!
//! A disagreement means one interpreter is wrong, and every verdict that rests
//! on the emulator is suspect until it is explained.
//!
//! # What is shared, and so not checked
//!
//! Both sides execute p-code from the same SLEIGH lifter, so a lift error both
//! execute identically is invisible here (the instruction-level differential
//! against the host CPU in `fission-emulator`'s tests covers that). The tiny
//! model walks the function's p-code as the decompiler lifted and assembled it
//! into blocks, while the emulator decodes instruction by instruction as it
//! goes; the decompiler's block assembly is therefore *on* the checked path.
//! Branch targets are resolved with `fission-pcode-ir`'s shared block helpers.
//!
//! # Refusals
//!
//! The tiny model supports integer p-code only and has no model of calls,
//! indirect branches or user ops. A run it cannot finish is a refusal, counted
//! by reason, never an agreement.

use std::collections::BTreeMap;

use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::NirType;

use crate::emu_driver::{CallStub, EmulatorHarness, StubbedEnd};
use crate::initial_state::{InitialState, RunPlan};
use crate::metamorphic::{PcodeEvalError, TinyModelOptions, run_pcode_tiny_model};

/// P-code ops the tiny model may run per call. Generous: a refusal on budget
/// should mean a loop the emulator's instruction budget would also stop.
pub const TINY_MODEL_STEP_BUDGET: usize = 2_000_000;

/// Disagreements kept per function, with their detail.
const MAX_REPORTED: usize = 4;

/// One run on which the two interpreters disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleDisagreement {
    pub seed: u64,
    pub run: u32,
    /// The registers and memory bytes that differ, as `name: emulator vs tiny`.
    pub detail: String,
}

/// The emulator and the tiny model over one function's runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OracleCrossReport {
    pub planned_runs: usize,
    /// Runs both finished and agreed on every compared register and byte.
    pub agreed: usize,
    /// Runs both finished and disagreed on.
    pub disagreed: usize,
    /// The first few disagreements.
    pub disagreements: Vec<OracleDisagreement>,
    /// Runs the tiny model could not finish, by reason.
    pub tiny_refused: BTreeMap<String, usize>,
    /// Runs the emulator did not return from, by reason.
    pub emulator_refused: BTreeMap<String, usize>,
    /// The registers compared on every run.
    pub compared_registers: Vec<String>,
}

impl OracleCrossReport {
    /// `agreed`, `disagreed`, `refused` (neither side's disagreement could be
    /// checked on any run), or `empty` (no run planned).
    #[must_use]
    pub fn category(&self) -> &'static str {
        if self.disagreed > 0 {
            "disagreed"
        } else if self.agreed > 0 {
            "agreed"
        } else if self.planned_runs == 0 {
            "empty"
        } else {
            "refused"
        }
    }
}

/// Run `address` `plan.runs` times on both interpreters and compare.
///
/// `Err` when the function cannot be set up at all: no lift, or its calls
/// cannot be listed (the emulator side stubs calls; the tiny model refuses
/// them).
pub fn cross_check_oracles(
    harness: &mut EmulatorHarness,
    binary: &LoadedBinary,
    address: u64,
    plan: &RunPlan,
) -> Result<OracleCrossReport, String> {
    let lifted = fission_decompiler::lift_function_pcode(binary, address)?;
    if let Some(incomplete) = &lifted.incomplete {
        // The model would stop where the lift did and agree with an emulator
        // that cannot get further either.
        return Err(format!("incomplete lift: {}", incomplete.message));
    }
    cross_check_oracles_with_pcode(harness, binary, address, &lifted.pcode, plan)
}

/// [`cross_check_oracles`] with the tiny model running `pcode` instead of the
/// function's own lift. For negative controls: a deliberately wrong `pcode`
/// must disagree with the emulator, or the comparison cannot see anything.
pub fn cross_check_oracles_with_pcode(
    harness: &mut EmulatorHarness,
    binary: &LoadedBinary,
    address: u64,
    pcode: &fission_pcode_ir::PcodeFunction,
    plan: &RunPlan,
) -> Result<OracleCrossReport, String> {
    let flow = crate::call_sites::call_sites(binary, address).map_err(|err| err.to_string())?;

    let (sp, pc) = harness.stack_and_pc_registers();
    let mut names: Vec<&'static str> = harness.general_registers();
    let ret = harness.return_register();
    if !names.iter().any(|n| n.eq_ignore_ascii_case(ret)) {
        names.push(ret);
    }
    names.retain(|n| !n.eq_ignore_ascii_case(pc));
    let compared: Vec<(String, u64, u32)> = names
        .iter()
        .filter_map(|&name| {
            harness
                .register_location(name)
                .filter(|&(_, size)| size <= 8)
                .map(|(offset, size)| (name.to_string(), offset, size))
        })
        .collect();
    let compared_names: Vec<String> = compared.iter().map(|(n, _, _)| n.clone()).collect();
    let pointer_bytes = (harness.pointer_bits() / 8) as usize;
    let slot_count = harness.argument_register_count();

    let mut report = OracleCrossReport {
        planned_runs: plan.runs,
        compared_registers: compared_names.clone(),
        ..OracleCrossReport::default()
    };

    for run in 0..plan.runs {
        let state = InitialState::new(plan.seed, run as u32);
        let args: Vec<u64> = (0..slot_count)
            .map(|slot| state.argument_word(slot, &NirType::Unknown, harness.pointer_bits()))
            .collect();
        if let Err(err) = harness.begin_run(address, &args, &state) {
            *report
                .emulator_refused
                .entry(format!("setup: {err}"))
                .or_default() += 1;
            continue;
        }

        // The tiny model starts from the machine's exact entry state: the
        // whole register file, and the return address the call pushed.
        let register_file = match harness.register_file() {
            Ok(bytes) => bytes,
            Err(err) => {
                *report
                    .emulator_refused
                    .entry(format!("register file: {err}"))
                    .or_default() += 1;
                continue;
            }
        };
        let entry_sp = harness
            .registers(&[sp.to_string()])
            .first()
            .map(|(_, v)| *v as u64)
            .unwrap_or(0);
        let ram_init: Vec<(u64, u8)> = harness
            .read_memory(entry_sp, pointer_bytes)
            .map(|bytes| {
                bytes
                    .into_iter()
                    .enumerate()
                    .map(|(i, b)| (entry_sp.wrapping_add(i as u64), b))
                    .collect()
            })
            .unwrap_or_default();
        let reg_inits: Vec<(u64, u32, u64)> = register_file
            .iter()
            .enumerate()
            .map(|(offset, &b)| (offset as u64, 1, u64::from(b)))
            .collect();

        let tiny = {
            let backing = |addr: u64| Some(harness.initial_byte(&state, addr));
            run_pcode_tiny_model(
                pcode,
                &reg_inits,
                &ram_init,
                &TinyModelOptions {
                    max_steps: TINY_MODEL_STEP_BUDGET,
                    backing: Some(&backing),
                },
            )
        };
        let zero = |_: usize| 0u64;
        let tiny = match tiny {
            Ok(run) => run,
            Err(PcodeEvalError::BudgetExceeded(_)) => {
                // A budget refusal is only innocent when the machine does not
                // return either; a tiny model that loops where the machine
                // returns is an interpreter disagreement in its own right.
                let returned = harness
                    .run_prepared(&flow, &CallStub::returning(&zero))
                    .is_ok_and(|run| matches!(run.end, StubbedEnd::Returned(_)));
                let reason = if returned {
                    "step budget, but the emulator returned"
                } else {
                    "step budget, and the emulator did not return"
                };
                *report.tiny_refused.entry(reason.to_string()).or_default() += 1;
                continue;
            }
            Err(err) => {
                *report.tiny_refused.entry(refusal_reason(&err)).or_default() += 1;
                continue;
            }
        };

        let machine = match harness.run_prepared(&flow, &CallStub::returning(&zero)) {
            Ok(run) => run,
            Err(err) => {
                *report
                    .emulator_refused
                    .entry(format!("run: {err}"))
                    .or_default() += 1;
                continue;
            }
        };
        if !matches!(machine.end, StubbedEnd::Returned(_)) {
            *report
                .emulator_refused
                .entry(stubbed_end_reason(&machine.end))
                .or_default() += 1;
            continue;
        }

        let mut differences: Vec<String> = Vec::new();
        let final_registers = harness.registers(&compared_names);
        for (name, offset, size) in &compared {
            let Some(&(_, emulator_value)) = final_registers.iter().find(|(n, _)| n == name) else {
                continue;
            };
            let emulator_value = mask(emulator_value as u64, *size);
            let tiny_value = mask(tiny.register(*offset, *size), *size);
            if emulator_value != tiny_value {
                differences.push(format!(
                    "{name}: emulator {emulator_value:#x} vs tiny {tiny_value:#x}"
                ));
            }
        }
        for (addr, byte) in &machine.all_writes {
            match tiny.stores.get(addr) {
                Some(t) if t == byte => {}
                Some(t) => differences.push(format!(
                    "[{addr:#x}]: emulator {byte:#04x} vs tiny {t:#04x}"
                )),
                None => differences.push(format!(
                    "[{addr:#x}]: emulator stored {byte:#04x}, tiny stored nothing"
                )),
            }
        }
        for (addr, t) in &tiny.stores {
            if !machine.all_writes.contains_key(addr) {
                differences.push(format!(
                    "[{addr:#x}]: tiny stored {t:#04x}, emulator stored nothing"
                ));
            }
        }

        if differences.is_empty() {
            report.agreed += 1;
        } else {
            report.disagreed += 1;
            if report.disagreements.len() < MAX_REPORTED {
                let shown: Vec<String> = differences.iter().take(8).cloned().collect();
                let more = differences.len().saturating_sub(shown.len());
                let mut detail = shown.join("; ");
                if more > 0 {
                    detail.push_str(&format!("; and {more} more"));
                }
                report.disagreements.push(OracleDisagreement {
                    seed: plan.seed,
                    run: run as u32,
                    detail,
                });
            }
        }
    }
    Ok(report)
}

fn mask(value: u64, size: u32) -> u64 {
    if size >= 8 {
        value
    } else {
        value & ((1u64 << (size * 8)) - 1)
    }
}

/// A refusal reason that groups: the opcode, not the address it was met at.
fn refusal_reason(err: &PcodeEvalError) -> String {
    match err {
        PcodeEvalError::UnsupportedOpcode(op) => format!("unsupported opcode {op:?}"),
        PcodeEvalError::BudgetExceeded(_) => "step budget".to_string(),
        PcodeEvalError::UnresolvedBranch(_) => {
            "branch target outside the lifted blocks".to_string()
        }
        PcodeEvalError::InvalidOperandCount(op) => format!("operand count of {op:?}"),
        PcodeEvalError::UnboundedDivideByZero => "division by zero".to_string(),
        PcodeEvalError::OutOfMemoryRead(_) => "unbacked memory read".to_string(),
        PcodeEvalError::EmptyFunction => "empty function".to_string(),
        PcodeEvalError::FellThroughWithoutReturn => "fell off the last block".to_string(),
        PcodeEvalError::WideValue(_) => "value wider than 8 bytes".to_string(),
    }
}

fn stubbed_end_reason(end: &StubbedEnd) -> String {
    match end {
        StubbedEnd::Returned(_) => "returned".to_string(),
        StubbedEnd::NoReturnCall(_) => "no-return call".to_string(),
        StubbedEnd::LeftDecodedCode(_) => "left decoded code".to_string(),
        StubbedEnd::Other(outcome) => {
            let text = format!("{outcome:?}");
            text.split(['(', ' ', '{'])
                .next()
                .unwrap_or("other")
                .to_string()
        }
    }
}
