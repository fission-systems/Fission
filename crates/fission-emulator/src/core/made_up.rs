//! Whether a run's result rests on a value nothing answered.
//!
//! Under [`UnansweredUseropPolicy::ContinueAsZero`](super::UnansweredUseropPolicy) a run goes on
//! past an operation nothing answers (a userop, an import, a syscall, a p-code opcode) with a zero
//! in place of its value. A caller that has to know whether the zero matters repeats the run with
//! another value ([`Emulator::set_made_up_answer`]) and compares the two.
//!
//! That says something only where the value is all the operation is seen to do, so the run counts
//! the operations it is true of ([`Emulator::varied_answers`]). Not among them are an operation
//! with no output, whose effect the p-code does not name, and one that was handed an address it
//! could have written through.

use super::Emulator;
use crate::os::env::HleResult;
use crate::pcode::eval::Evaluator;
use crate::pcode::page_map::AccessKind;
use anyhow::Result;
use fission_pcode_ir::ir::{PcodeOp, Varnode};

/// Arguments of an import looked at where the convention passes fewer in registers.
const IMPORT_ARGUMENTS: usize = 6;

/// See the module documentation.
#[derive(Debug, Default)]
pub(crate) struct MadeUpAnswers {
    value: Option<u64>,
    varied: u64,
}

/// An operation about to be dispatched in a run that varies answers.
#[derive(Clone, Copy)]
pub(crate) struct Dispatched {
    value: u64,
    /// `EmulatorMetrics::unanswered_total` before it.
    unanswered: u64,
    /// It was handed an address it can write through.
    may_write: bool,
    syscall: bool,
}

impl Emulator {
    /// Give `value` for everything nothing answers, in place of the zero; `None` goes back to it.
    /// Restarts the count of [`Self::varied_answers`].
    pub fn set_made_up_answer(&mut self, value: Option<u64>) {
        self.made_up = MadeUpAnswers { value, varied: 0 };
    }

    /// How many unanswered operations got the value of [`Self::set_made_up_answer`] and were not
    /// seen to be able to do anything else. When this is less than what the run counted as
    /// unanswered, another run with the same result shows nothing.
    pub fn varied_answers(&self) -> u64 {
        self.made_up.varied
    }

    fn dispatched(&self, value: u64, handed: &[u64], syscall: bool) -> Dispatched {
        let pages = &self.state.page_map;
        Dispatched {
            value,
            unanswered: self.metrics.unanswered_total(),
            may_write: (handed.iter())
                .any(|&address| pages.check_access(address, AccessKind::Write).is_ok()),
            syscall,
        }
    }

    /// Before the userop `id` with these inputs.
    pub(crate) fn before_userop(&mut self, id: u32, inputs: &[u64]) -> Option<Dispatched> {
        let value = self.made_up.value?;
        let syscall = (self.userop_map.get(&id)).is_some_and(|n| self.is_syscall_entry(n, inputs));
        // A system call's arguments are registers the p-code does not name.
        let handed = match syscall {
            true => [inputs, &self.syscall_args()].concat(),
            false => inputs.to_vec(),
        };
        Some(self.dispatched(value, &handed, syscall))
    }

    /// After it: if nothing answered it, its output holds the value.
    pub(crate) fn vary_userop(&mut self, before: Option<Dispatched>, op: &PcodeOp) -> Result<()> {
        let Some(before) = self.unanswered_since(before) else {
            return Ok(());
        };
        // Neither does it name the register a system call answers in.
        if before.syscall && self.set_syscall_return(before.value).is_err() {
            self.write_return_val(before.value)?;
        }
        if let Some(out) = &op.output {
            self.fill(out, before.value)?;
        }
        self.count_varied(before, before.syscall || op.output.is_some());
        Ok(())
    }

    /// After a p-code operation the evaluator does not implement.
    pub(crate) fn vary_unimplemented(&mut self, op: &PcodeOp) -> Result<()> {
        if let (Some(value), Some(out)) = (self.made_up.value, &op.output) {
            self.fill(out, value)?;
            self.made_up.varied += 1;
        }
        Ok(())
    }

    /// Before an import's stub.
    pub(crate) fn before_import(&mut self) -> Option<Dispatched> {
        let value = self.made_up.value?;
        let count = self.arch.cc.arg_regs().len().max(IMPORT_ARGUMENTS);
        let handed: Vec<u64> = (0..count).filter_map(|n| self.read_arg(n).ok()).collect();
        Some(self.dispatched(value, &handed, false))
    }

    /// After it: if no stub answered, every register a result could be in holds the value.
    pub(crate) fn vary_import(
        &mut self,
        before: Option<Dispatched>,
        result: &HleResult,
    ) -> Result<()> {
        let Some(before) = self.unanswered_since(before) else {
            return Ok(());
        };
        if !matches!(result, HleResult::Continue) {
            return Ok(());
        }
        let link = self.arch.cc.return_addr_reg().unwrap_or_default();
        let mut results = self.arch.cc.killed_by_call().to_vec();
        results.retain(|register| !register.eq_ignore_ascii_case(link));
        results.push(self.arch.cc.return_reg());
        let float_results = self.arch.cc.fp_return_regs();
        results.extend(float_results.unwrap_or_default());
        for register in results {
            // A core without floating point has no such register, and no result in it.
            if let Ok((space_id, offset, size)) = self.register_location(register) {
                let register = Varnode {
                    space_id,
                    offset,
                    size,
                    is_constant: false,
                    constant_val: 0,
                };
                self.fill(&register, before.value)?;
            }
        }
        self.count_varied(before, float_results.is_some());
        Ok(())
    }

    /// `before`, if the operation dispatched then went unanswered.
    fn unanswered_since(&self, before: Option<Dispatched>) -> Option<Dispatched> {
        before.filter(|before| self.metrics.unanswered_total() > before.unanswered)
    }

    fn count_varied(&mut self, before: Dispatched, only_a_value: bool) {
        if only_a_value && !before.may_write {
            self.made_up.varied += 1;
        }
    }

    /// Write `value` to all of `out`, repeated where it is wider than the value.
    fn fill(&mut self, out: &Varnode, value: u64) -> Result<()> {
        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver);
        if out.size <= 8 {
            return evaluator.write_varnode_u64(out, value);
        }
        let bytes = value.to_le_bytes().into_iter().cycle();
        evaluator.write_varnode_bytes(out, &bytes.take(out.size as usize).collect::<Vec<u8>>())
    }
}
