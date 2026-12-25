//! What the Linux `ptrace` backend implements on each host architecture.
//!
//! The backend reads and writes registers through the host's
//! `user_regs_struct`, and plants a software breakpoint as `INT3` (`0xCC`).
//! Both are implemented for x86-64 hosts only. On any other host a breakpoint
//! would write an x86 opcode into the tracee (on AArch64, over the low byte of
//! a 4-byte instruction), and every operation that takes a stop (launch,
//! continue, step, event polling) fails at the register read. The capability
//! report says so, from the same predicate that refuses those operations.
//! Attach, detach, memory access, module lists and process enumeration need
//! no registers and stay as they are.
//!
//! Pure functions of the architecture name, compiled on every host so their
//! tests run everywhere.

use fission_dynamic::debug::capabilities::{
    BackendAvailability, CapabilityReason, DebugBackendCapabilities, DebugBackendKind,
    DebugOperation, RuntimeRequirement,
};

/// Whether the backend implements register access, the operations that take
/// a stop, and `INT3` software breakpoints on a Linux host whose
/// `std::env::consts::ARCH` is `host_arch`.
///
/// Must agree with the `cfg(target_arch = "x86_64")` register code in
/// `linux/debugger.rs`.
pub(crate) fn native_control_implemented(host_arch: &str) -> bool {
    host_arch == "x86_64"
}

/// The operations that need [`native_control_implemented`]: each reads the
/// tracee's registers (launch at the exec stop, continue and step on the way
/// off a breakpoint, event polling at every stop) or writes `INT3`.
const HOST_ISA_OPERATIONS: [DebugOperation; 6] = [
    DebugOperation::Launch,
    DebugOperation::ContinueExecution,
    DebugOperation::PollEvent,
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

/// Why an operation is refused on a host without native control.
fn refusal_cause(operation: DebugOperation) -> &'static str {
    match operation {
        DebugOperation::SoftwareBreakpoints => {
            "the breakpoint instruction is x86 INT3, which would corrupt this host's code"
        }
        DebugOperation::RegisterRead => "the backend reads the x86-64 user_regs_struct only",
        _ => {
            "it reads the tracee's registers at every stop, which this backend does on x86-64 only"
        }
    }
}

/// The error an operation the capability report lists as `unsupported` on
/// `host_arch` answers with: the operation's contract name and the report's
/// reason.
pub(crate) fn native_control_refusal(host_arch: &str, operation: DebugOperation) -> String {
    let name = serde_json::to_value(operation)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{operation:?}"));
    format!(
        "{name} on Linux is implemented for x86-64 hosts only \
         (this host is {host_arch}; native_debugger_not_implemented): {}",
        refusal_cause(operation)
    )
}

/// The guard every such operation runs first in `linux/debugger.rs`, before
/// a child is started or the tracee is resumed, read or written: refuse
/// exactly what [`linux_ptrace_capabilities`] reports `unsupported` for
/// `host_arch`, and nothing else.
pub(crate) fn check_native_control(
    host_arch: &str,
    operation: DebugOperation,
) -> Result<(), String> {
    if native_control_implemented(host_arch) || !HOST_ISA_OPERATIONS.contains(&operation) {
        Ok(())
    } else {
        Err(native_control_refusal(host_arch, operation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_dynamic::debug::capabilities::OperationSupport;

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
            assert!(
                !matches!(
                    support(&report, operation),
                    OperationSupport::Unsupported { .. }
                ),
                "{operation:?}"
            );
        }
        assert!(native_control_implemented("x86_64"));
    }

    /// On AArch64 (and any other non-x86-64 host) the backend would write an
    /// x86 `INT3` into the tracee and cannot read registers, so the report
    /// must claim neither, nor any operation that takes a stop. Only those
    /// six operations change; attach stays conditional.
    #[test]
    fn a_non_x86_64_host_reports_every_operation_that_needs_registers_unsupported() {
        // Spelled out rather than read from `HOST_ISA_OPERATIONS`, so that
        // dropping one from the list fails here.
        let needs_registers = [
            DebugOperation::Launch,
            DebugOperation::ContinueExecution,
            DebugOperation::PollEvent,
            DebugOperation::SingleStep,
            DebugOperation::SoftwareBreakpoints,
            DebugOperation::RegisterRead,
        ];
        let x86_64 = linux_ptrace_capabilities("x86_64");
        for host_arch in ["aarch64", "arm", "riscv64", "x86"] {
            assert!(!native_control_implemented(host_arch), "{host_arch}");
            let report = linux_ptrace_capabilities(host_arch);
            assert_eq!(report.operations.len(), DebugOperation::ALL.len());
            for entry in &report.operations {
                let expected = if needs_registers.contains(&entry.operation) {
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

            // Attach takes no stop of its own and reads no registers.
            assert_eq!(
                support(&report, DebugOperation::Attach),
                &OperationSupport::Conditional {
                    requirements: vec![RuntimeRequirement::PtracePolicyAllowsAttach],
                },
                "{host_arch}"
            );

            let json = serde_json::to_value(&report).unwrap();
            let launch = json["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["operation"] == "launch")
                .unwrap();
            assert_eq!(launch["support"]["status"], "unsupported");
            assert_eq!(
                launch["support"]["reason"],
                "native_debugger_not_implemented"
            );
        }
    }

    /// The guard the backend runs first in each of these operations refuses
    /// them on AArch64, by contract name and with the report's reason, lets
    /// them through on x86-64, and leaves every other operation alone. The
    /// live tests that exercise the same refusals only run on a non-x86-64
    /// host; this runs on every one.
    #[test]
    fn the_operation_guard_refuses_exactly_what_the_report_lists_unsupported() {
        let names = [
            (DebugOperation::Launch, "launch"),
            (DebugOperation::ContinueExecution, "continue_execution"),
            (DebugOperation::PollEvent, "poll_event"),
            (DebugOperation::SingleStep, "single_step"),
            (DebugOperation::SoftwareBreakpoints, "software_breakpoints"),
            (DebugOperation::RegisterRead, "register_read"),
        ];
        for (operation, name) in names {
            let error = check_native_control("aarch64", operation)
                .expect_err(&format!("{name} must be refused on aarch64"));
            assert!(
                error.starts_with(name)
                    && error.contains("this host is aarch64")
                    && error.contains("native_debugger_not_implemented"),
                "{error}"
            );
            assert_eq!(check_native_control("x86_64", operation), Ok(()), "{name}");
        }
        let report = linux_ptrace_capabilities("aarch64");
        for operation in DebugOperation::ALL {
            let refused = check_native_control("aarch64", operation).is_err();
            let unsupported_here = matches!(
                support(&report, operation),
                OperationSupport::Unsupported {
                    reason: CapabilityReason::NativeDebuggerNotImplemented
                }
            );
            assert_eq!(refused, unsupported_here, "{operation:?}");
        }
        assert_eq!(
            check_native_control("aarch64", DebugOperation::Attach),
            Ok(())
        );
    }
}
