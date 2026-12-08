//! What the Linux `ptrace` backend implements on each host architecture.
//!
//! The backend reads and writes registers through the host's
//! `user_regs_struct`, and plants a software breakpoint as `INT3` (`0xCC`).
//! Both are implemented for x86-64 hosts only. On any other host a breakpoint
//! would write an x86 opcode into the tracee (on AArch64, over the low byte of
//! a 4-byte instruction), and stepping and register reads fail. The capability
//! report says so, from the same predicate that gates the breakpoint write.
//!
//! Pure functions of the architecture name, compiled on every host so their
//! tests run everywhere.

use crate::debug::capabilities::{
    BackendAvailability, CapabilityReason, DebugBackendCapabilities, DebugBackendKind,
    DebugOperation, RuntimeRequirement,
};

/// Whether the backend implements register access, single-step and `INT3`
/// software breakpoints on a Linux host whose `std::env::consts::ARCH` is
/// `host_arch`.
///
/// Must agree with the `cfg(target_arch = "x86_64")` register code in
/// `linux/debugger.rs`.
pub(crate) fn native_control_implemented(host_arch: &str) -> bool {
    host_arch == "x86_64"
}

/// The operations that need [`native_control_implemented`].
const HOST_ISA_OPERATIONS: [DebugOperation; 3] = [
    DebugOperation::SingleStep,
    DebugOperation::SoftwareBreakpoints,
    DebugOperation::RegisterRead,
];

/// The Linux `ptrace` backend's capability report on a host whose
/// `std::env::consts::ARCH` is `host_arch`.
///
/// `host_arch` selects the operations only; the report's `host` field is the
/// build's own, as for every backend.
pub(crate) fn linux_ptrace_capabilities(host_arch: &str) -> DebugBackendCapabilities {
    let mut report = DebugBackendCapabilities::new(
        DebugBackendKind::LinuxPtrace,
        BackendAvailability::Available,
        &[
            DebugOperation::ProcessEnumeration,
            DebugOperation::Launch,
            DebugOperation::Attach,
            DebugOperation::Detach,
            DebugOperation::ContinueExecution,
            DebugOperation::PollEvent,
            DebugOperation::SingleStep,
            DebugOperation::SoftwareBreakpoints,
            DebugOperation::RegisterRead,
            DebugOperation::MemoryRead,
            DebugOperation::MemoryWrite,
            DebugOperation::ModuleList,
        ],
    )
    .conditionally_supporting(
        DebugOperation::Launch,
        &[RuntimeRequirement::PtracePolicyAllowsLaunch],
    )
    .conditionally_supporting(
        DebugOperation::Attach,
        &[RuntimeRequirement::PtracePolicyAllowsAttach],
    )
    .conditionally_supporting(
        DebugOperation::ModuleList,
        &[RuntimeRequirement::TargetProcessAllowsDebugging],
    );
    if !native_control_implemented(host_arch) {
        for operation in HOST_ISA_OPERATIONS {
            report = report.unsupporting(operation, CapabilityReason::NativeDebuggerNotImplemented);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::capabilities::OperationSupport;

    fn support(report: &DebugBackendCapabilities, operation: DebugOperation) -> &OperationSupport {
        &report
            .operation(operation)
            .expect("every operation has an entry")
            .support
    }

    /// An x86-64 host keeps the report it had before the host check: the
    /// builder below is the one `LinuxDebugger::capabilities` used to run.
    #[test]
    fn an_x86_64_host_keeps_the_report_it_had() {
        let before = DebugBackendCapabilities::new(
            DebugBackendKind::LinuxPtrace,
            BackendAvailability::Available,
            &[
                DebugOperation::ProcessEnumeration,
                DebugOperation::Launch,
                DebugOperation::Attach,
                DebugOperation::Detach,
                DebugOperation::ContinueExecution,
                DebugOperation::PollEvent,
                DebugOperation::SingleStep,
                DebugOperation::SoftwareBreakpoints,
                DebugOperation::RegisterRead,
                DebugOperation::MemoryRead,
                DebugOperation::MemoryWrite,
                DebugOperation::ModuleList,
            ],
        )
        .conditionally_supporting(
            DebugOperation::Launch,
            &[RuntimeRequirement::PtracePolicyAllowsLaunch],
        )
        .conditionally_supporting(
            DebugOperation::Attach,
            &[RuntimeRequirement::PtracePolicyAllowsAttach],
        )
        .conditionally_supporting(
            DebugOperation::ModuleList,
            &[RuntimeRequirement::TargetProcessAllowsDebugging],
        );
        let report = linux_ptrace_capabilities("x86_64");
        assert_eq!(report, before);
        for operation in HOST_ISA_OPERATIONS {
            assert_eq!(
                support(&report, operation),
                &OperationSupport::Supported,
                "{operation:?}"
            );
        }
        assert!(native_control_implemented("x86_64"));
    }

    /// On AArch64 (and any other non-x86-64 host) the backend would write an
    /// x86 `INT3` into the tracee and cannot read registers, so the report
    /// must not claim either. Only those three operations change.
    #[test]
    fn a_non_x86_64_host_reports_breakpoints_stepping_and_registers_unsupported() {
        let x86_64 = linux_ptrace_capabilities("x86_64");
        for host_arch in ["aarch64", "arm", "riscv64", "x86"] {
            assert!(!native_control_implemented(host_arch), "{host_arch}");
            let report = linux_ptrace_capabilities(host_arch);
            assert_eq!(report.operations.len(), DebugOperation::ALL.len());
            for entry in &report.operations {
                let expected = if HOST_ISA_OPERATIONS.contains(&entry.operation) {
                    OperationSupport::Unsupported {
                        reason: CapabilityReason::NativeDebuggerNotImplemented,
                    }
                } else {
                    support(&x86_64, entry.operation).clone()
                };
                assert_eq!(
                    entry.support, expected,
                    "{host_arch}: {:?}",
                    entry.operation
                );
            }

            let json = serde_json::to_value(&report).unwrap();
            let breakpoints = json["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["operation"] == "software_breakpoints")
                .unwrap();
            assert_eq!(breakpoints["support"]["status"], "unsupported");
            assert_eq!(
                breakpoints["support"]["reason"],
                "native_debugger_not_implemented"
            );
        }
    }
}
