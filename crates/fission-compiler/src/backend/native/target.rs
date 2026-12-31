//! The forms a backend may emit and their generated templates: a form id and
//! its operands become a word without a SLEIGH spec.

use fission_sleigh::instruction_form::{Form, InstructionTemplate};
use fission_sleigh::runtime::Operand;

use super::asm::Pending;
use super::declared::{A64_FORMS, RV64_FORMS};
use super::tables::{aarch64, riscv64};

/// One ISA's forms and their templates, both in form id order.
pub(super) struct Target {
    pub forms: &'static [Form],
    pub templates: &'static [InstructionTemplate],
}

pub(super) const AARCH64: Target = Target {
    forms: A64_FORMS,
    templates: aarch64::TEMPLATES,
};

pub(super) const RISCV64: Target = Target {
    forms: RV64_FORMS,
    templates: riscv64::TEMPLATES,
};

impl Target {
    /// The word for `operands` in form `form`, in an instruction at `address`.
    pub(super) fn word(
        &self,
        form: usize,
        operands: &[Operand],
        address: u64,
    ) -> Result<u32, String> {
        self.templates[form]
            .encode(operands, address)
            .map_err(|why| {
                let Form {
                    mnemonic, syntax, ..
                } = self.forms[form];
                format!("`{mnemonic} {syntax}` {operands:?} at {address:#x}: {why}")
            })
    }

    /// The word of a branch at `address`, now that its target is known.
    pub(super) fn branch(
        &self,
        pending: &Pending,
        address: u64,
        target: u64,
    ) -> Result<u32, String> {
        let mut operands = pending.operands.clone();
        operands.push(Operand::Address(target));
        self.word(pending.form, &operands, address)
    }
}

#[cfg(test)]
mod tests {
    use fission_sleigh::runtime::Operand;

    use super::super::declared::{A64, Rv64};
    use super::*;

    fn register(name: &str) -> Operand {
        Operand::Register(name.to_string())
    }

    fn immediate(value: i64) -> Operand {
        Operand::Immediate(value)
    }

    /// The error names the instruction as it is written, its operands and its
    /// address.
    fn refused(error: &str, syntax: &str, operand: &str, address: &str) {
        for part in [syntax, operand, address] {
            assert!(error.contains(part), "{part:?} is not in {error}");
        }
    }

    #[test]
    fn a_value_that_does_not_fit_is_an_error_naming_the_instruction() {
        let addi = |value| {
            let operands = [register("t0"), register("t1"), immediate(value)];
            RISCV64.word(Rv64::Addi as usize, &operands, 0x40)
        };
        assert_eq!(addi(2047), Ok(0x7ff3_0293));
        let error = addi(-2049).expect_err("-2049 does not fit 12 signed bits");
        refused(&error, "`addi {}, {}, {}`", "Immediate(-2049)", "0x40");

        let operands = [register("x0"), register("x1"), immediate(4096)];
        let error = AARCH64
            .word(A64::AddImm as usize, &operands, 0x40)
            .expect_err("4096 does not fit 12 bits");
        refused(&error, "`add {}, {}, #{}`", "Immediate(4096)", "0x40");
    }

    #[test]
    fn sp_in_a_form_without_sp_is_an_error() {
        // In the shifted form that number is the zero register.
        let operands = [register("x0"), register("sp"), register("x1")];
        let error = AARCH64
            .word(A64::AddShifted as usize, &operands, 8)
            .expect_err("the shifted form has no sp");
        refused(&error, "`add {}, {}, {}`", "Register(\"sp\")", "0x8");
    }

    #[test]
    fn a_branch_out_of_reach_is_an_error() {
        let jump = Pending {
            form: Rv64::Jal as usize,
            operands: vec![register("zero")],
        };
        let at = 0x100;
        assert!(RISCV64.branch(&jump, at, at + (1 << 20) - 2).is_ok());
        let error = RISCV64
            .branch(&jump, at, at + (1 << 20))
            .expect_err("`jal` reaches just under 1 MiB ahead");
        refused(&error, "`jal {}, {}`", "Address(1048832)", "0x100");
    }
}
