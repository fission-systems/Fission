//! Tests for the `leads` query.
//!
//! The fixtures are the same six functions written once for x86-64 (SysV)
//! and once for 32-bit ARM (AAPCS), assembled from `testdata/*.s`:
//!
//! - `run_cmd(arg)`: `sprintf(buf, "ping -c 1 %s", arg); system(buf)`
//! - `handler(fd)`: `recv(fd, in, 256, 0); run_cmd(in)`
//! - `literal_cmd()`: `system("reboot")` as a tail jump      (negative control)
//! - `const_fmt(x)`: `sprintf(buf, "%d", x)`                 (negative control)
//! - `unrelated()`: `system(get_version())`                   (negative control)
//! - `env_cmd()`: `system(getenv("CMD"))`
//! - `loop_cmd(p)`: a loop whose body branches, bumps `p` and makes a call,
//!   then `system(p)` (loop-carried), `system("reboot")` from a register the
//!   loop never touches, and `system(buf)` with a stack buffer -- the stack
//!   pointer crosses the in-loop call with a net change of zero, so both
//!   must stay exact
//! - `orphan`: code after `main`'s return that no function entry names
//!   (`main`'s extent is unknown, as in a stripped binary); its call must not
//!   be credited to `main`
//!
//! The ARM build loads its format strings from literal pools; the x86 build
//! uses immediates. Both resolve through the same p-code walk.

use fission_core::architecture::{ArchitectureDescriptor, BinaryLoadSpec};
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};

use super::*;

const TEXT: u64 = 0x1000;
const RODATA: u64 = 0x23000;
const RODATA_FILE_OFFSET: usize = 0x1000;

const RUN_CMD: u64 = 0x1000;
const HANDLER: u64 = 0x1040;
const LITERAL_CMD: u64 = 0x1080;
const CONST_FMT: u64 = 0x10c0;
const UNRELATED: u64 = 0x1100;
const ENV_CMD: u64 = 0x1140;
const MAIN: u64 = 0x1180;
const LOOP_CMD: u64 = 0x11c0;
const STUBS: u64 = 0x1300;

#[derive(Clone, Copy)]
enum Isa {
    X86_64,
    Arm32,
}

fn fixture(isa: Isa) -> LoadedBinary {
    let (code, language, compiler, architecture): (&[u8], _, _, _) = match isa {
        Isa::X86_64 => (
            include_bytes!("testdata/leads_x64.bin"),
            "x86:LE:64:default",
            "gcc",
            ArchitectureDescriptor::new("x86", "little", 64, "default", None, "x86_64"),
        ),
        Isa::Arm32 => (
            include_bytes!("testdata/leads_arm32.bin"),
            "ARM:LE:32:v8",
            "default",
            ArchitectureDescriptor::new("ARM", "little", 32, "v8", None, "EM_ARM"),
        ),
    };
    let mut image = vec![0u8; RODATA_FILE_OFFSET + 0x100];
    image[..code.len()].copy_from_slice(code);
    for (address, text) in [
        (0x23004, "ping -c 1 %s"),
        (0x23014, "reboot"),
        (0x23024, "%d"),
        (0x23034, "CMD"),
    ] {
        let at = RODATA_FILE_OFFSET + (address - RODATA) as usize;
        image[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let function = |name: &str, address: u64, size: u64, is_import: bool| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        is_import,
        ..Default::default()
    };
    LoadedBinaryBuilder::new("leads-fixture.elf".to_string(), DataBuffer::Heap(image))
        .format("ELF")
        .entry_point(MAIN)
        .load_spec(BinaryLoadSpec::new("ELF", 0, language, compiler, "test"))
        .architecture(architecture)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: TEXT,
            virtual_size: 0x400,
            file_offset: 0,
            file_size: 0x400,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: RODATA,
            virtual_size: 0x100,
            file_offset: RODATA_FILE_OFFSET as u64,
            file_size: 0x100,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .add_functions(vec![
            function("run_cmd", RUN_CMD, 0x40, false),
            function("handler", HANDLER, 0x40, false),
            function("literal_cmd", LITERAL_CMD, 0x40, false),
            function("const_fmt", CONST_FMT, 0x40, false),
            function("unrelated", UNRELATED, 0x40, false),
            function("env_cmd", ENV_CMD, 0x40, false),
            // Unknown extent, like a stripped binary's discovered entries.
            function("main", MAIN, 0, false),
            function("loop_cmd", LOOP_CMD, 0x80, false),
            function("system", STUBS, 0x10, true),
            function("sprintf", STUBS + 0x10, 0x10, true),
            function("recv", STUBS + 0x20, 0x10, true),
            function("get_version", STUBS + 0x30, 0x10, true),
            function("getenv", STUBS + 0x40, 0x10, true),
        ])
        .build()
        .expect("fixture binary")
}

fn report(isa: Isa, query: &LeadsQuery) -> LeadsReport {
    analyze_call_leads(&fixture(isa), query).expect("leads analysis")
}

fn site<'a>(report: &'a LeadsReport, function: u64, sink: &str) -> &'a SinkSite {
    report
        .sites
        .iter()
        .find(|site| {
            site.function.as_ref().map(|owner| owner.address) == Some(function) && site.sink == sink
        })
        .unwrap_or_else(|| panic!("no {sink} site in 0x{function:x}: {:#?}", report.sites))
}

fn argument(site: &SinkSite, slot: usize) -> &SiteArgument {
    site.arguments
        .iter()
        .find(|argument| argument.slot == slot)
        .unwrap_or_else(|| panic!("no slot {slot}: {site:#?}"))
}

fn only_kind(argument: &SiteArgument) -> &OriginKind {
    assert_eq!(argument.origins.len(), 1, "{argument:#?}");
    &argument.origins[0].kind
}

fn literal(text: &str) -> impl Fn(&OriginKind) -> bool + '_ {
    move |kind| matches!(kind, OriginKind::StringLiteral { text: found, .. } if found == text)
}

fn check_fixture(isa: Isa) {
    let report = report(isa, &LeadsQuery::default());
    assert_eq!(report.schema, LEADS_SCHEMA);
    assert_eq!(report.coverage.sink_sites, 10, "{:#?}", report.sites);
    assert_eq!(report.coverage.sites_unanalyzed, 1, "{:#?}", report.sites);
    assert_eq!(
        report.coverage.sites_without_function, 1,
        "{:#?}",
        report.sites
    );

    // recv -> handler's buffer -> run_cmd(param 0) -> sprintf "%s" -> buf -> system.
    let system = site(&report, RUN_CMD, "system");
    assert_eq!(system.call_kind, CallKind::Call);
    assert!(
        matches!(
            only_kind(argument(system, 0)),
            OriginKind::FrameAddress { .. }
        ),
        "{system:#?}"
    );
    assert!(system.source_reached, "{system:#?}");
    let flow = system
        .flows
        .iter()
        .find(|flow| flow.end.is_source())
        .expect("source flow");
    assert!(
        matches!(&flow.end, FlowEnd::Source { name, function, taint: SourceTaint::OutSlot(1), .. }
            if name == "recv" && *function == HANDLER),
        "{flow:#?}"
    );
    let has_step = |wanted: &dyn Fn(&FlowStep) -> bool| flow.steps.iter().any(wanted);
    assert!(has_step(&|step| matches!(step,
        FlowStep::BufferWriter { callee, slot: 0, function, .. } if callee == "sprintf" && *function == RUN_CMD)));
    assert!(has_step(&|step| matches!(step,
        FlowStep::CopiedFrom { slot: 2, conversion: Some(conversion), .. } if conversion == "%s")));
    assert!(has_step(&|step| matches!(
        step,
        FlowStep::Parameter {
            function: RUN_CMD,
            index: 0
        }
    )));
    assert!(has_step(&|step| matches!(
        step,
        FlowStep::CallerArgument {
            function: HANDLER,
            slot: 0,
            ..
        }
    )));
    assert!(has_step(&|step| matches!(step,
        FlowStep::BufferWriter { callee, slot: 1, .. } if callee == "recv")));

    // The format routine itself is a sink: literal format, tainted "%s".
    let sprintf = site(&report, RUN_CMD, "sprintf");
    assert!(
        literal("ping -c 1 %s")(only_kind(argument(sprintf, 1))),
        "{sprintf:#?}"
    );
    let vararg = argument(sprintf, 2);
    assert_eq!(vararg.conversion.as_deref(), Some("%s"));
    assert_eq!(only_kind(vararg), &OriginKind::Parameter { index: 0 });
    assert!(sprintf.source_reached, "{sprintf:#?}");

    // Negative control: a literal command through a tail jump.
    let literal_site = site(&report, LITERAL_CMD, "system");
    assert_eq!(literal_site.call_kind, CallKind::TailJump);
    assert!(
        literal("reboot")(only_kind(argument(literal_site, 0))),
        "{literal_site:#?}"
    );
    assert!(!literal_site.source_reached);
    assert!(
        literal_site.flows.iter().all(
            |flow| matches!(&flow.end, FlowEnd::StringLiteral { text, .. } if text == "reboot")
        ),
        "{literal_site:#?}"
    );

    // Negative control: a constant "%d" format.
    let const_fmt = site(&report, CONST_FMT, "sprintf");
    assert!(
        literal("%d")(only_kind(argument(const_fmt, 1))),
        "{const_fmt:#?}"
    );
    assert_eq!(argument(const_fmt, 2).conversion.as_deref(), Some("%d"));
    assert!(!const_fmt.source_reached, "{const_fmt:#?}");

    // Negative control: the command comes from an unrelated callee.
    let unrelated = site(&report, UNRELATED, "system");
    assert!(
        matches!(only_kind(argument(unrelated, 0)),
            OriginKind::CallReturn { callee_name: Some(name), .. } if name == "get_version"),
        "{unrelated:#?}"
    );
    assert!(!unrelated.source_reached);
    assert!(
        unrelated
            .flows
            .iter()
            .all(|flow| matches!(&flow.end, FlowEnd::ReturnOfFunction { name: Some(name), .. } if name == "get_version")),
        "{unrelated:#?}"
    );

    // A source through a return value.
    let env = site(&report, ENV_CMD, "system");
    assert!(
        env.flows.iter().any(|flow| matches!(&flow.end,
        FlowEnd::Source { name, taint: SourceTaint::Return, .. } if name == "getenv")),
        "{env:#?}"
    );

    // A value bumped around a loop is not claimed exact; one the loop never
    // writes keeps its single origin through the back edge.
    let loop_sites: Vec<&SinkSite> = report
        .sites
        .iter()
        .filter(|site| site.function.as_ref().map(|owner| owner.address) == Some(LOOP_CMD))
        .collect();
    assert_eq!(loop_sites.len(), 3, "{loop_sites:#?}");
    let carried = &argument(loop_sites[0], 0).origins;
    assert!(
        carried.iter().any(|origin| origin.kind
            == OriginKind::Unknown {
                reason: UnknownReason::LoopCarried
            }),
        "{carried:#?}"
    );
    assert!(
        carried.iter().all(|origin| matches!(
            origin.kind,
            OriginKind::Unknown { .. } | OriginKind::Parameter { index: 0 }
        )),
        "{carried:#?}"
    );
    assert!(
        literal("reboot")(only_kind(argument(loop_sites[1], 0))),
        "{loop_sites:#?}"
    );
    // The stack pointer crosses the in-loop call with a net change of zero
    // (x86: push -8, return +8; ARM: extrapop 0): the buffer stays exact.
    assert!(
        matches!(
            only_kind(argument(loop_sites[2], 0)),
            OriginKind::FrameAddress { .. }
        ),
        "{loop_sites:#?}"
    );

    // The orphan call is reported, unattributed, never credited to `main`.
    let orphan_call = match isa {
        Isa::X86_64 => 0x11a1,
        Isa::Arm32 => 0x11a8,
    };
    let orphan = report
        .sites
        .iter()
        .find(|site| site.call_site == orphan_call)
        .unwrap_or_else(|| panic!("orphan site: {:#?}", report.sites));
    assert_eq!(orphan.function, None, "{orphan:#?}");
    assert_eq!(
        orphan.unanalyzed,
        Some(UnknownReason::OutsideDiscoveredFunction),
        "{orphan:#?}"
    );

    assert_eq!(report.coverage.sites_with_source, 3, "{:#?}", report.sites);
    assert!(
        report.call_paths.contains(&CallPath {
            source: "recv".to_string(),
            sink: "system".to_string(),
            functions: vec![HANDLER, RUN_CMD],
        }),
        "{:#?}",
        report.call_paths
    );
    assert!(report.call_paths_complete);
}

#[test]
fn x86_64_fixture_reports_sources_and_negative_controls() {
    check_fixture(Isa::X86_64);
}

#[test]
fn arm32_fixture_reports_sources_and_negative_controls() {
    check_fixture(Isa::Arm32);
}

#[test]
fn argument_slots_come_from_the_cspec() {
    let x86 = report(Isa::X86_64, &LeadsQuery::default());
    let first = |report: &LeadsReport| {
        report
            .abi
            .argument_registers
            .first()
            .map(|name| name.to_ascii_lowercase())
    };
    assert_eq!(first(&x86).as_deref(), Some("rdi"));
    assert_eq!(x86.abi.argument_registers.len(), 6);
    let arm = report(Isa::Arm32, &LeadsQuery::default());
    assert_eq!(first(&arm).as_deref(), Some("r0"));
    assert_eq!(arm.abi.argument_registers.len(), 4);
}

#[test]
fn a_caller_named_source_turns_a_negative_control_into_a_lead() {
    // The unrelated callee is a lead only because the query says so: the
    // classification is catalog data, not a branch in the analysis.
    let query = LeadsQuery {
        sources: merge_sources(true, vec!["get_version".parse().unwrap()]),
        ..LeadsQuery::default()
    };
    for isa in [Isa::X86_64, Isa::Arm32] {
        let report = report(isa, &query);
        assert!(site(&report, UNRELATED, "system").source_reached);
    }
}

#[test]
fn caller_budget_is_reported_as_truncation() {
    let query = LeadsQuery {
        budgets: LeadsBudgets {
            max_depth: 0,
            ..LeadsBudgets::default()
        },
        ..LeadsQuery::default()
    };
    let report = report(Isa::X86_64, &query);
    let system = site(&report, RUN_CMD, "system");
    assert!(!system.source_reached);
    assert!(
        system.flows.iter().any(|flow| flow.end
            == FlowEnd::Truncated {
                reason: TruncationReason::Depth
            }),
        "{system:#?}"
    );
}

#[test]
fn report_is_deterministic() {
    let query = LeadsQuery::default();
    let first = serde_json::to_string(&report(Isa::Arm32, &query)).unwrap();
    let second = serde_json::to_string(&report(Isa::Arm32, &query)).unwrap();
    assert_eq!(first, second);
}

#[test]
fn narrow_immediate_inside_pie_text_is_a_constant_not_code_pointer() {
    let binary = fixture(Isa::X86_64);
    let frontend =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            binary.load_spec().expect("spec"),
        )
        .expect("frontends")
        .into_iter()
        .next()
        .expect("frontend");
    let abi = ArgumentAbi::for_binary(&binary, 2, 3).expect("abi");
    let query = LeadsQuery::default();
    let graph = CallGraph::default();
    let names = NamedCallGraphView::new(&graph, &binary.functions);
    let engine = Engine {
        binary: &binary,
        abi: &abi,
        frontend: &frontend,
        ram_space: 3,
        graph: &graph,
        names: &names,
        query: &query,
        functions: FxHashMap::default(),
        coverage: LeadsCoverage::default(),
    };
    // 0x1100 is inside `.text` (0x1000..0x1400).
    assert!(matches!(
        engine.origin(&Sym::IntConst(0x1100)).kind,
        OriginKind::Constant { value: 0x1100 }
    ));
    // Full pointer-width constant (e.g. RIP-relative lea) still classifies as code.
    assert!(matches!(
        engine.origin(&Sym::Const(0x1100)).kind,
        OriginKind::CodeAddress { address: 0x1100 }
    ));
}
