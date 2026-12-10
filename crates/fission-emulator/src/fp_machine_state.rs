//! Strict concrete FP register-state comparison, independent of ABI
//! preservation. No instruction semantics are implemented here.
use anyhow::{Result, ensure};

use crate::Emulator;

/// A byte-exact snapshot of the modeled x86 FP register bank. Alias families
/// are captured once at their widest view (ST for MMX, ZMM for XMM/YMM).
/// This is deliberately strict: undefined or empty-slot payloads are not
/// normalized. It is a diagnostic comparison, not a proof of equivalence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86FpMachineState {
    pointer_size: u8,
    values: Vec<(String, Vec<u8>)>,
}

/// One register with differing concrete bytes in two strict snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpRegisterDifference {
    pub name: String,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

impl X86FpMachineState {
    /// Compare identical x86 register profiles and report all differences,
    /// without losing high bits of SIMD or extended FP registers.
    pub fn differences(&self, after: &Self) -> Result<Vec<FpRegisterDifference>> {
        ensure!(
            self.pointer_size == after.pointer_size && self.values.len() == after.values.len(),
            "different x86 FP machine profiles"
        );
        let mut result = Vec::new();
        for ((name, before), (other, after)) in self.values.iter().zip(&after.values) {
            ensure!(
                name == other && before.len() == after.len(),
                "different FP register layout"
            );
            if before != after {
                result.push(FpRegisterDifference {
                    name: name.clone(),
                    before: before.clone(),
                    after: after.clone(),
                });
            }
        }
        Ok(result)
    }
}

impl Emulator {
    /// Capture the modeled concrete x87/SSE/AVX register state, including
    /// opmasks and SLEIGH's separate condition bits. This does not capture
    /// memory, OS state, XCR0, or unmodeled XSAVE components.
    pub fn snapshot_x86_fp_machine(&mut self) -> Result<X86FpMachineState> {
        ensure!(self.arch.name.starts_with("x86:"), "not an x86 target");
        ensure!(
            !self.shadow_mode.is_on(),
            "strict FP comparison requires concrete state"
        );
        let pointer_size = self.arch.pointer_size;
        let mut names: Vec<(String, usize)> = [
            ("FPUControlWord", 2),
            ("FPUStatusWord", 2),
            ("FPUTagWord", 2),
            ("FPULastInstructionOpcode", 2),
            ("FPUInstructionPointer", pointer_size as usize),
            ("FPUDataPointer", pointer_size as usize),
            ("FPUPointerSelector", 2),
            ("FPUDataSelector", 2),
            ("MXCSR", 4),
            ("C0", 1),
            ("C1", 1),
            ("C2", 1),
            ("C3", 1),
        ]
        .into_iter()
        .map(|(name, size)| (name.to_owned(), size))
        .collect();
        names.extend((0..8).map(|i| (format!("ST{i}"), 10)));
        names.extend((0..if pointer_size == 8 { 32 } else { 8 }).map(|i| (format!("ZMM{i}"), 64)));
        names.extend((0..8).map(|i| (format!("K{i}"), 8)));
        let mut values = Vec::with_capacity(names.len());
        for (name, size) in names {
            let (space, offset, actual) = self.register_location(&name)?;
            ensure!(
                actual as usize == size,
                "unexpected FP register width for {name}"
            );
            values.push((name, self.state.read_space(space, offset, size)?));
        }
        Ok(X86FpMachineState {
            pointer_size,
            values,
        })
    }
}
