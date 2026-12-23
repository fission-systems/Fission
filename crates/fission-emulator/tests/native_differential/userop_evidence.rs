//! Which userops the host CPU has actually checked (P-code+ P0-1E).
//!
//! # The question
//!
//! A compared case that contains a `CALLOTHER` does not say the userop was
//! checked. Its answer may feed nothing the harness compares (a masked flag, a
//! dead temporary), or the instruction may be right for another reason. So a
//! case only counts as evidence for userop `U` when `U`'s answer *mattered*:
//!
//! 1. the baseline run agrees with the CPU, and
//! 2. the same run with `U` answered by **zero** -- the answer the emulator
//!    used to invent for any userop it did not model -- no longer agrees.
//!
//! (2) is the sensitivity control. Without it, "the case passed" and "the
//! userop is right" are not the same statement. The oracle is the processor,
//! which does not read SLEIGH, so agreement here is not SLEIGH agreeing with
//! itself (ADR 0017).
//!
//! # What this is not
//!
//! - Not a proof for all inputs: a witness is one random state. The count of
//!   witnessing states is reported next to the cases, never replaced by a
//!   verdict.
//! - Not evidence for a userop with no output. Its effect is not a value, so a
//!   state diff cannot witness it; those are reported under their own column
//!   and are never counted as checked.
//! - Instruction-level masks for results the manual leaves undefined still
//!   apply; a userop whose only observable effect is masked is not witnessed.
//! - Scoped to the host ISA of this run. A ledger from x86-64 says nothing
//!   about AArch64 and vice versa.

use std::collections::BTreeMap;

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode};

/// Per-userop counts for one run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UseropEvidence {
    /// Compared cases whose lift contains this userop.
    pub compared: u64,
    /// Of those, the baseline agreed with the CPU.
    pub agreed: u64,
    /// Of those, the zero-answer variant no longer agreed: the answer mattered
    /// and was right. This is the evidence.
    pub witnessed: u64,
    /// Agreed, but the zero-answer variant also agreed: the case does not
    /// discriminate this userop (answer unobserved, masked, or coincidentally
    /// zero).
    pub not_discriminating: u64,
    /// Agreed, and the variant could not run (fault or unmodeled).
    pub variant_failed: u64,
    /// Compared cases where the userop has no output: not observable by a
    /// state diff, never counted as checked.
    pub no_output: u64,
    /// Cases that did not compare because this userop was unanswered.
    pub unanswered: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub userops: BTreeMap<String, UseropEvidence>,
}

impl Ledger {
    pub fn entry(&mut self, name: &str) -> &mut UseropEvidence {
        self.userops.entry(name.to_string()).or_default()
    }

    /// Every agreed case lands in exactly one of the three outcomes, so no
    /// case is silently dropped from the evidence.
    pub fn assert_accounted(&self) {
        for (name, e) in &self.userops {
            assert_eq!(
                e.agreed,
                e.witnessed + e.not_discriminating + e.variant_failed,
                "userop `{name}`: agreed cases are not all accounted for: {e:?}"
            );
            assert!(
                e.agreed + e.no_output <= e.compared,
                "userop `{name}`: more outcomes than compared cases: {e:?}"
            );
        }
    }

    /// One line for the run log; the full table is `markdown`.
    pub fn print_summary(&self) {
        let mut valued = 0;
        let mut witnessed = 0;
        let mut no_output = 0;
        for e in self.userops.values() {
            if e.no_output > 0 && e.agreed == 0 {
                no_output += 1;
            } else {
                valued += 1;
                if e.witnessed > 0 {
                    witnessed += 1;
                }
            }
        }
        println!(
            "   userop oracle: {} userops reached by compared cases; {witnessed} of {valued} with an output witnessed by the CPU; {no_output} with no output (not observable by a state diff); set FISSION_NATIVE_DIFF_USEROP_LEDGER=<path> for the table",
            self.userops.len()
        );
    }

    pub fn markdown(&self, isa: &str, host: &str, seed: u64) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "## Userop oracle ledger: {isa}\n\nhost: {host}; seed: {seed:#x}\n\n"
        ));
        out.push_str(
            "| userop | compared | agreed | witnessed | not discriminating | variant failed | no output | unanswered |\n|---|---:|---:|---:|---:|---:|---:|---:|\n",
        );
        for (name, e) in &self.userops {
            out.push_str(&format!(
                "| `{name}` | {} | {} | {} | {} | {} | {} | {} |\n",
                e.compared,
                e.agreed,
                e.witnessed,
                e.not_discriminating,
                e.variant_failed,
                e.no_output,
                e.unanswered
            ));
        }
        out
    }
}

/// The userop names (resolved by `name_of`) the lift calls, once each.
pub fn userops_in(ops: &[PcodeOp], name_of: impl Fn(&PcodeOp) -> String) -> Vec<String> {
    let mut names: Vec<String> = ops
        .iter()
        .filter(|op| op.opcode == PcodeOpcode::CallOther)
        .map(&name_of)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Whether any call to `name` writes a value.
pub fn has_output(ops: &[PcodeOp], name: &str, name_of: impl Fn(&PcodeOp) -> String) -> bool {
    ops.iter()
        .any(|op| op.opcode == PcodeOpcode::CallOther && op.output.is_some() && name_of(op) == name)
}

/// `ops` with every call to `name` that has an output answered by zero:
/// `out = out ^ out`, which is zero at any width and keeps the op count, the
/// sequence numbers and so every intra-instruction branch offset unchanged.
/// Calls to other userops, and calls to `name` with no output, are untouched.
pub fn answer_with_zero(
    ops: &[PcodeOp],
    name: &str,
    name_of: impl Fn(&PcodeOp) -> String,
) -> Vec<PcodeOp> {
    ops.iter()
        .map(|op| {
            let Some(out) = op.output.clone() else {
                return op.clone();
            };
            if op.opcode != PcodeOpcode::CallOther || name_of(op) != name {
                return op.clone();
            }
            PcodeOp {
                opcode: PcodeOpcode::IntXor,
                inputs: vec![out.clone(), out.clone()],
                output: Some(out),
                ..op.clone()
            }
        })
        .collect()
}

/// The userop an `Unmodeled` message names, from either spelling the harness
/// can see: the typed error ``unanswered userop `name` at 0x..`` or the metric
/// list `unhandled userop ["name", ..]`.
pub fn unanswered_names(message: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(rest) = message.split("unanswered userop `").nth(1) {
        if let Some(name) = rest.split('`').next() {
            names.push(name.to_string());
        }
    }
    if let Some(rest) = message.split("unhandled userop [").nth(1) {
        if let Some(list) = rest.split(']').next() {
            for item in list.split(',') {
                let item = item.trim().trim_matches('"');
                // `name (dispatch error)` is the metric key of a failed handler.
                let item = item.split(" (").next().unwrap_or(item);
                if !item.is_empty() {
                    names.push(item.to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::ir::Varnode;

    fn vn(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn call(seq: u32, id: i64, out: Option<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: seq,
            opcode: PcodeOpcode::CallOther,
            address: 0x1000,
            output: out,
            inputs: vec![Varnode {
                space_id: 0,
                offset: id as u64,
                size: 4,
                is_constant: true,
                constant_val: id,
            }],
            asm_mnemonic: None,
        }
    }

    fn name_of(op: &PcodeOp) -> String {
        match op.inputs.first().map(|v| v.constant_val) {
            Some(1) => "alpha".into(),
            Some(2) => "beta".into(),
            other => format!("userop_{other:?}"),
        }
    }

    #[test]
    fn zero_variant_changes_only_the_named_userop_with_an_output() {
        let ops = vec![
            call(0, 1, Some(vn(0, 16))),
            call(1, 2, Some(vn(32, 8))),
            call(2, 1, None),
        ];
        let v = answer_with_zero(&ops, "alpha", name_of);
        assert_eq!(v.len(), ops.len());
        assert_eq!(v[0].opcode, PcodeOpcode::IntXor);
        assert_eq!(v[0].inputs, vec![vn(0, 16), vn(0, 16)]);
        assert_eq!(v[0].output, Some(vn(0, 16)));
        assert_eq!(v[0].seq_num, 0, "sequence numbers stay put");
        assert_eq!(v[1], ops[1], "another userop is untouched");
        assert_eq!(v[2], ops[2], "a call with no output has nothing to zero");
    }

    #[test]
    fn userops_in_lists_each_name_once_and_has_output_sees_only_valued_calls() {
        let ops = vec![
            call(0, 1, None),
            call(1, 1, None),
            call(2, 2, Some(vn(0, 4))),
        ];
        assert_eq!(userops_in(&ops, name_of), vec!["alpha", "beta"]);
        assert!(!has_output(&ops, "alpha", name_of));
        assert!(has_output(&ops, "beta", name_of));
    }

    #[test]
    fn unanswered_names_reads_both_spellings() {
        assert_eq!(
            unanswered_names("unanswered userop `rdrand` at 0x1000: no handler"),
            vec!["rdrand"]
        );
        assert_eq!(
            unanswered_names("unhandled userop [\"a\", \"b (dispatch error)\"]"),
            vec!["a", "b"]
        );
        assert!(unanswered_names("left the instruction for 0x4").is_empty());
    }

    #[test]
    fn markdown_has_one_row_per_userop_in_name_order() {
        let mut l = Ledger::default();
        l.entry("zeta").witnessed = 2;
        l.entry("alpha").compared = 1;
        let md = l.markdown("x86_64", "host", 1);
        let a = md.find("`alpha`").unwrap();
        let z = md.find("`zeta`").unwrap();
        assert!(a < z);
        assert!(md.contains("| `zeta` | 0 | 0 | 2 |"));
    }
}
