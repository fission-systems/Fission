use fission_emulator::metrics::EmulatorMetrics;
use fission_pcode_ir::ir::PcodeOpcode;

#[test]
fn metrics_tracks_unimplemented() {
    let mut m = EmulatorMetrics::default();
    m.note_unimplemented(PcodeOpcode::CPoolRef);
    m.note_unimplemented(PcodeOpcode::CPoolRef);
    m.note_unimplemented(PcodeOpcode::New);
    m.note_syscall(1);
    m.note_syscall(60);
    m.note_guest_syscall(64);
    m.note_userop("syscall");
    assert_eq!(m.unimplemented_opcodes.get("CPoolRef"), Some(&2));
    assert_eq!(m.syscalls.get(&1), Some(&1));
    assert_eq!(m.guest_syscalls.get(&64), Some(&1));
    let top = m.top_unimplemented(1);
    assert_eq!(top[0].0, "CPoolRef");
    assert!(m.summary_line().contains("CPoolRef=2"));
    assert_eq!(m.unimplemented_total(), 3);
    assert_eq!(m.unimplemented_kinds(), 2);
}

#[test]
fn unimplemented_budget_gate() {
    let mut m = EmulatorMetrics::default();
    assert!(m.check_unimplemented_budget(0, 0).is_ok());
    m.note_unimplemented(PcodeOpcode::CPoolRef);
    assert!(m.check_unimplemented_budget(0, 0).is_err());
    assert!(m.check_unimplemented_budget(1, 1).is_ok());
    m.note_unimplemented(PcodeOpcode::New);
    assert!(m.check_unimplemented_budget(2, 1).is_err()); // kinds=2 > 1
    assert!(m.check_unimplemented_budget(2, 2).is_ok());
    let err = m.check_unimplemented_budget(0, 0).unwrap_err();
    assert!(err.contains("budget exceeded"), "{err}");
}

#[test]
fn hle_and_quality_budget_gate() {
    let mut m = EmulatorMetrics::default();
    assert!(m.check_hle_budget(0, 0).is_ok());
    m.note_hle_miss("strlen");
    m.note_hle_miss("strlen");
    m.note_unknown_syscall(999);
    assert_eq!(m.hle_miss_total(), 2);
    assert_eq!(m.unknown_syscall_total(), 1);
    assert!(m.check_hle_budget(1, 1).is_err());
    assert!(m.check_hle_budget(2, 1).is_ok());
    assert!(m.check_quality_budget(0, 0, 2, 1).is_ok());
    m.note_unimplemented(PcodeOpcode::CPoolRef);
    assert!(m.check_quality_budget(0, 0, 2, 1).is_err());
    assert!(m.summary_line().contains("hle_miss=2"));
}

#[test]
fn sandbox_metrics_report_json_budget() {
    use fission_emulator::SandboxMetricsReport;
    let mut m = EmulatorMetrics::default();
    m.instructions = 12;
    m.note_unimplemented(PcodeOpcode::CPoolRef);
    let ok =
        SandboxMetricsReport::from_run("x.elf", "ELF", true, 0x400000, m.clone(), Some((1, 1)));
    assert!(ok.budget_ok());
    let bad = SandboxMetricsReport::from_run("x.elf", "ELF", true, 0x400000, m, Some((0, 0)));
    assert!(!bad.budget_ok());
    let json = bad.to_json_pretty().expect("json");
    assert!(json.contains("unimplemented_opcodes"));
    assert!(json.contains("\"ok\": false") || json.contains("\"ok\":false"));
}

#[test]
fn taint_report_adds_scope_completeness_without_breaking_older_json() {
    use fission_emulator::metrics::TaintReport;

    let old_report: TaintReport =
        serde_json::from_str(r#"{"sources":[],"hits":[]}"#).expect("old taint JSON");
    assert_eq!(old_report.control_tracking_complete, None);
    assert_eq!(old_report.control_scopes_dropped, 0);

    let current = TaintReport {
        control_tracking_complete: Some(false),
        control_scopes_dropped: 1,
        ..TaintReport::default()
    };
    let json = serde_json::to_value(current).expect("current taint JSON");
    assert_eq!(json["control_tracking_complete"], false);
    assert_eq!(json["control_scopes_dropped"], 1);
}

/// An HLE miss is a warning on the report itself, not only a counter: the
/// fallback value can decide the guest's verdict. A clean run's JSON has no
/// `warnings` key at all, so its shape is what it was.
#[test]
fn sandbox_report_warns_on_hle_misses_and_only_then() {
    use fission_emulator::{ReportWarning, SandboxMetricsReport};

    let clean =
        SandboxMetricsReport::from_run("b", "ELF", true, 0, EmulatorMetrics::default(), None);
    assert!(clean.warnings.is_empty());
    let json = clean.to_json_pretty().expect("json");
    assert!(!json.contains("\"warnings\""), "{json}");

    let mut m = EmulatorMetrics::default();
    m.note_hle_miss("memcmp");
    m.note_hle_miss("strchr");
    m.note_hle_miss("strchr");
    let missed = SandboxMetricsReport::from_run("b", "ELF", true, 0, m, None);
    assert_eq!(missed.warnings.len(), 1);
    let warning = &missed.warnings[0];
    assert_eq!(warning.code, ReportWarning::HLE_MISS);
    assert!(warning.message.contains("memcmp x1"), "{}", warning.message);
    assert!(warning.message.contains("strchr x2"), "{}", warning.message);
    let value: serde_json::Value =
        serde_json::from_str(&missed.to_json_pretty().expect("json")).expect("parse");
    assert_eq!(value["warnings"][0]["code"], "hle_miss");
}
