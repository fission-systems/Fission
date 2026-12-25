#![cfg(feature = "interactive_runtime")]

use fission_dynamic::debug::{
    BackendAvailability, CapabilityReason, DebugBackendCapabilities, DebugBackendKind,
    DebugOperation, ExecutionBackend, OperationSupport, RuntimeRequirement,
};

fn support(report: &DebugBackendCapabilities, operation: DebugOperation) -> &OperationSupport {
    &report
        .operation(operation)
        .expect("every operation has an explicit capability")
        .support
}

#[test]
fn emulator_capabilities_match_its_agent_operations() {
    let backend = fission_dynamic::debug::EmulatorBackend::new();
    let report = backend.capabilities();

    assert_eq!(report.backend, DebugBackendKind::Emulator);
    assert_eq!(report.availability, BackendAvailability::Available);
    assert_eq!(report.operations.len(), DebugOperation::ALL.len());
    assert_eq!(
        support(&report, DebugOperation::Launch),
        &OperationSupport::Conditional {
            requirements: vec![RuntimeRequirement::BinaryFormatAndArchitectureAreSupported],
        }
    );
    assert_eq!(
        support(&report, DebugOperation::Attach),
        &OperationSupport::Conditional {
            requirements: vec![RuntimeRequirement::EmulatedMachineIsRunning],
        }
    );
    assert_eq!(
        support(&report, DebugOperation::MemoryWatchpoints),
        &OperationSupport::Supported
    );
    assert_eq!(
        support(&report, DebugOperation::ExecuteMemoryBreakpoints),
        &OperationSupport::Unsupported {
            reason: CapabilityReason::OperationNotImplemented,
        }
    );
    assert_eq!(
        support(&report, DebugOperation::ProcessEnumeration),
        &OperationSupport::Unsupported {
            reason: CapabilityReason::OperationNotImplemented,
        }
    );
}
