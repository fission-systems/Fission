//! Audits initial-state admissibility, observable-frame exclusions,
//! termination/fault mismatches, and report denominators in `fission-dir`.

use fission_dir::product::UnresolvedEffectKind;
use fission_dir::report::VerifyOutcome;
use fission_dir::{
    AdmissibleCase, BUDGET_STOP_RUNS, ConstraintKind, EmulatorHarness, EscapedFramePointer,
    FoundationIdentity, FrameExclusionJustification, Grounding, InitialStateDomain, MachineFlow,
    RunPlan, TerminationKind, WitnessKind, call_sites, check_admissible_case,
    check_ground_truth_report, decompile_one,
};
use fission_emulator::GuestTrap;
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt,
};
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const TEST_CODE_VADDR: u64 = 0x40_1000;

struct TempElf {
    path: PathBuf,
}

impl Drop for TempElf {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Build a minimal valid x86-64 static ELF executable mapping `.text` at `0x401000`.
fn build_x86_64_elf(tag: &str, code: &[u8]) -> TempElf {
    build_x86_64_elf_with_bss(tag, code, None)
}

/// [`build_x86_64_elf`] plus, when `bss` is `(address, size)`, a writable
/// zero-initialized `.bss` of that extent: a `PT_LOAD` with no file bytes and
/// a `SHT_NOBITS` section.
fn build_x86_64_elf_with_bss(tag: &str, code: &[u8], bss: Option<(u64, u64)>) -> TempElf {
    let shstrtab: &[u8] = b"\0.text\0.shstrtab\0.bss\0";
    let section_count: u16 = if bss.is_some() { 4 } else { 3 };
    let code_off = 0x1000u64;
    let shstr_off = code_off + code.len() as u64;
    let shoff = (shstr_off + shstrtab.len() as u64 + 7) & !7;
    let total_len = shoff as usize + usize::from(section_count) * 64;
    let mut buf = vec![0u8; total_len];

    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[24..32].copy_from_slice(&TEST_CODE_VADDR.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&(1 + u16::from(bss.is_some())).to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&section_count.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    // Single PT_LOAD RX segment covering [0x400000 .. 0x401000 + code.len())
    let p_off = 64usize;
    let filesz = code_off + code.len() as u64;
    buf[p_off..p_off + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[p_off + 4..p_off + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[p_off + 8..p_off + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    buf[p_off + 16..p_off + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr
    buf[p_off + 24..p_off + 32].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_paddr
    buf[p_off + 32..p_off + 40].copy_from_slice(&filesz.to_le_bytes());
    buf[p_off + 40..p_off + 48].copy_from_slice(&filesz.to_le_bytes());
    buf[p_off + 48..p_off + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    if let Some((addr, size)) = bss {
        let p = p_off + 56;
        buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p + 4..p + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
        buf[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
        buf[p + 24..p + 32].copy_from_slice(&addr.to_le_bytes());
        // p_filesz stays 0: nothing in the file backs it.
        buf[p + 40..p + 48].copy_from_slice(&size.to_le_bytes());
        buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let s3 = shoff as usize + 192;
        buf[s3..s3 + 4].copy_from_slice(&17u32.to_le_bytes()); // sh_name -> ".bss"
        buf[s3 + 4..s3 + 8].copy_from_slice(&8u32.to_le_bytes()); // SHT_NOBITS
        buf[s3 + 8..s3 + 16].copy_from_slice(&3u64.to_le_bytes()); // SHF_WRITE | SHF_ALLOC
        buf[s3 + 16..s3 + 24].copy_from_slice(&addr.to_le_bytes());
        buf[s3 + 24..s3 + 32].copy_from_slice(&code_off.to_le_bytes());
        buf[s3 + 32..s3 + 40].copy_from_slice(&size.to_le_bytes());
        buf[s3 + 48..s3 + 56].copy_from_slice(&16u64.to_le_bytes());
    }

    buf[code_off as usize..code_off as usize + code.len()].copy_from_slice(code);
    buf[shstr_off as usize..shstr_off as usize + shstrtab.len()].copy_from_slice(shstrtab);

    // Section 1: .text
    let s1 = shoff as usize + 64;
    buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name -> ".text"
    buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    buf[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
    buf[s1 + 16..s1 + 24].copy_from_slice(&TEST_CODE_VADDR.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&code_off.to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    buf[s1 + 48..s1 + 56].copy_from_slice(&16u64.to_le_bytes());

    // Section 2: .shstrtab
    let s2 = shoff as usize + 128;
    buf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // sh_name -> ".shstrtab"
    buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    buf[s2 + 24..s2 + 32].copy_from_slice(&shstr_off.to_le_bytes());
    buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "fission_dir_admissibility_{}_{}_{tag}.elf",
        std::process::id(),
        seq
    ));
    std::fs::write(&path, &buf).expect("write temp ELF64 fixture");
    TempElf { path }
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/ground_truth_fixture.elf")
}

fn win64_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_mingw_control_flow.exe")
}

fn symbol_address(binary: &LoadedBinary, name: &str) -> u64 {
    let inner = binary.inner();
    if let Some(&idx) = inner.function_name_index.get(name) {
        return inner.functions[idx].address;
    }
    binary
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("symbol {name} not found"))
        .address
}

fn int_ty(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn ptr_ty() -> NirType {
    NirType::Ptr(Box::new(int_ty(8, false)))
}

fn binding(name: &str, ty: NirType) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: None,
        initializer: None,
    }
}

fn make_hir(
    name: &str,
    params: Vec<NirBinding>,
    locals: Vec<NirBinding>,
    return_type: NirType,
    body: Vec<HirStmt>,
) -> HirFunction {
    HirFunction {
        name: name.to_string(),
        params,
        locals,
        return_type,
        body,
        ..HirFunction::default()
    }
}

fn leaf_grounding(
    path: &std::path::Path,
    address: u64,
    frame_offsets: BTreeMap<String, i64>,
) -> Grounding {
    let flow = LoadedBinary::from_file(path)
        .ok()
        .and_then(|bin| call_sites(&bin, address).ok())
        .unwrap_or_else(|| MachineFlow {
            instructions: [address].into_iter().collect(),
            ..MachineFlow::default()
        });
    Grounding {
        flow: Some(flow),
        frame_offsets,
        ..Grounding::default()
    }
}

fn to_prehir_expr(expr: &HirExpr) -> PreHirExpr {
    match expr {
        HirExpr::Var(name) => PreHirExpr::Var(name.clone()),
        HirExpr::Const(v, ty) => PreHirExpr::Const(*v, ty.clone()),
        HirExpr::Cast { ty, expr } => PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(to_prehir_expr(expr)),
        },
        HirExpr::Load { ptr, ty } => PreHirExpr::Load {
            ptr: Box::new(to_prehir_expr(ptr)),
            ty: ty.clone(),
        },
        HirExpr::PtrOffset { base, offset } => PreHirExpr::PtrOffset {
            base: Box::new(to_prehir_expr(base)),
            offset: *offset,
        },
        HirExpr::AddressOfLocal(name) => PreHirExpr::AddressOfLocal(name.clone()),
        HirExpr::Call {
            origin,
            target,
            args,
            ty,
        } => PreHirExpr::Call {
            origin: *origin,
            target: target.clone(),
            args: args.iter().map(to_prehir_expr).collect(),
            ty: ty.clone(),
        },
        HirExpr::Binary { op, lhs, rhs, ty } => PreHirExpr::Binary {
            op: match op {
                HirBinaryOp::Add => PreHirBinaryOp::Add,
                HirBinaryOp::Sub => PreHirBinaryOp::Sub,
                HirBinaryOp::Mul => PreHirBinaryOp::Mul,
                HirBinaryOp::Div => PreHirBinaryOp::Div,
                other => panic!("unsupported binary op in test helper: {other:?}"),
            },
            lhs: Box::new(to_prehir_expr(lhs)),
            rhs: Box::new(to_prehir_expr(rhs)),
            ty: ty.clone(),
        },
        other => panic!("unsupported expr in test helper: {other:?}"),
    }
}

fn to_prehir_stmt(stmt: &HirStmt) -> PreHirStmt {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => PreHirStmt::Assign {
            origin: Default::default(),
            lhs: match lhs {
                HirLValue::Var(name) => PreHirLValue::Var(name.clone()),
                HirLValue::Deref { ptr, ty } => PreHirLValue::Deref {
                    ptr: Box::new(to_prehir_expr(ptr)),
                    ty: ty.clone(),
                },
                other => panic!("unsupported lvalue in test helper: {other:?}"),
            },
            rhs: to_prehir_expr(rhs),
        },
        HirStmt::Return(expr, _) => {
            PreHirStmt::Return(expr.as_ref().map(to_prehir_expr), Default::default())
        }
        HirStmt::Expr(expr, _) => PreHirStmt::Expr(to_prehir_expr(expr), Default::default()),
        other => panic!("unsupported stmt in test helper: {other:?}"),
    }
}

fn to_prehir_binding(b: &NirBinding) -> PreHirBinding {
    PreHirBinding {
        name: b.name.clone(),
        ty: b.ty.clone(),
        surface_type_name: b.surface_type_name.clone(),
        origin: b.origin,
        initializer: b.initializer.as_ref().map(to_prehir_expr),
    }
}

fn to_prehir(hir: &HirFunction) -> PreHirFunction {
    PreHirFunction {
        name: hir.name.clone(),
        params: hir.params.iter().map(to_prehir_binding).collect(),
        locals: hir.locals.iter().map(to_prehir_binding).collect(),
        return_type: hir.return_type.clone(),
        body: hir.body.iter().map(to_prehir_stmt).collect(),
        ..PreHirFunction::default()
    }
}

fn dummy_foundation(addr: u64) -> FoundationIdentity {
    FoundationIdentity {
        model_version: 1,
        function_address: addr,
        block_count: 1,
        op_count: 1,
        digest: 0xdead_beef,
    }
}

/// 1. Escaping frame pointer:
/// `mov dword ptr [rsp - 4], edi; lea rax, [rsp - 4]; ret`
/// Returns `&local` inside the private frame.
/// - Corrupted HIR (omits storing `a` into `local`) MUST be caught as `Diverged`.
/// - Matching HIR MUST flag `EscapedFramePointer::Returned` and `Unjustified` frame
///   exclusion (never silently reporting clean `Equivalent`).
#[test]
fn escaping_frame_pointer_catches_write_loss_and_refuses_unjustified_pass() {
    // 89 7c 24 fc        mov [rsp - 4], edi
    // 48 8d 44 24 fc     lea rax, [rsp - 4]
    // c3                 ret
    let elf = build_x86_64_elf(
        "escape_frame_ptr",
        &[0x89, 0x7c, 0x24, 0xfc, 0x48, 0x8d, 0x44, 0x24, 0xfc, 0xc3],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let frame_offsets: BTreeMap<String, i64> = [("local_x".to_string(), -12)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);

    let buggy_hir = make_hir(
        "escape_buggy",
        vec![binding("param_1", int_ty(32, true))],
        vec![binding("local_x", int_ty(32, true))],
        ptr_ty(),
        vec![HirStmt::Return(
            Some(HirExpr::AddressOfLocal("local_x".to_string())),
            Default::default(),
        )],
    );
    let buggy_report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&buggy_hir),
        &buggy_hir,
        &AdmissibleCase {
            args: &[0x1234_5678],
            initial_memory: &[],
        },
        &grounding,
    );
    // The tree drops the store into the escaped local. Only the machine
    // stored there, and the local's extent is the decompiler's inference, so
    // the byte could as well be machine-private state: never agreement, and
    // the object difference is named in the reason.
    match &buggy_report.outcome {
        VerifyOutcome::Inconclusive { reason } => assert!(
            reason.contains("escaped frame object byte"),
            "reason must name the escaped object difference: {reason}"
        ),
        other => panic!("dropped escaped-frame store must be inconclusive, got {other:?}"),
    }

    let matching_hir = make_hir(
        "escape_match",
        vec![binding("param_1", int_ty(32, true))],
        vec![binding("local_x", int_ty(32, true))],
        ptr_ty(),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("local_x".to_string()),
                rhs: HirExpr::Var("param_1".to_string()),
            },
            HirStmt::Return(
                Some(HirExpr::AddressOfLocal("local_x".to_string())),
                Default::default(),
            ),
        ],
    );
    let matching_report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching_hir),
        &matching_hir,
        &AdmissibleCase {
            args: &[0x1234_5678],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(matching_report.outcome, VerifyOutcome::Inconclusive { .. }),
        "returning an escaped frame pointer must not claim Equivalent; got {:?}",
        matching_report.outcome
    );
    assert_eq!(matching_report.denominators.unjustified_frame_runs, 1);
    assert_eq!(matching_report.denominators.unknown_runs, 1);
    let witness = &matching_report.witnesses[0];
    let audit = witness.frame_audit.as_ref().expect("frame audit");
    assert!(
        audit
            .escaped_frame_pointers
            .iter()
            .any(|e| matches!(e, EscapedFramePointer::Returned(_))),
        "expected Returned escape in {audit:?}"
    );
    assert!(matches!(
        audit.justification,
        FrameExclusionJustification::Unjustified { .. }
    ));
}

/// 2. Caller stack writes above `entry_sp` (previously swallowed by `FRAME_ABOVE = 64`):
/// `mov [rsp + 16], edi; xor eax, eax; ret`
#[test]
fn caller_stack_write_above_entry_sp_is_not_excluded_by_frame() {
    // 89 7c 24 10    mov [rsp + 0x10], edi
    // 31 c0          xor eax, eax
    // c3             ret
    let elf = build_x86_64_elf(
        "caller_stack_write",
        &[0x89, 0x7c, 0x24, 0x10, 0x31, 0xc0, 0xc3],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let hir = make_hir(
        "missing_caller_stack_store",
        vec![binding("param_1", int_ty(32, true))],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &PreHirFunction::default(),
        &hir,
        &AdmissibleCase {
            args: &[0x5566_7788],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "caller stack store above entry SP must not be silently dropped: {report:?}"
    );
    let native_divs = report.native_admissible_divergences();
    assert_eq!(native_divs.len(), 1);
    let audit = native_divs[0].frame_audit.as_ref().expect("frame audit");
    assert!(
        !audit.caller_stack_write_addrs.is_empty(),
        "expected caller_stack_write_addrs recorded: {audit:?}"
    );
}

/// 3. Out-param pointer aliasing into the stack frame (`entry_sp - 0x200`):
/// Writes through the aliased frame pointer remain observable instead of being
/// discarded as private locals.
#[test]
fn out_param_aliasing_private_frame_remains_observable() {
    // 89 37    mov dword ptr [rdi], esi
    // 31 c0    xor eax, eax
    // c3       ret
    let elf = build_x86_64_elf("out_param_alias", &[0x89, 0x37, 0x31, 0xc0, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    harness
        .begin_native_run(TEST_CODE_VADDR, &[0, 0])
        .expect("probe sp");
    let cfa = harness.cfa().expect("cfa");
    let alias_addr = cfa - 8 - 0x200;
    let initial_memory = [
        (alias_addr, 0u8),
        (alias_addr + 1, 0),
        (alias_addr + 2, 0),
        (alias_addr + 3, 0),
    ];

    let matching_hir = make_hir(
        "write_alias_ok",
        vec![
            binding("param_1", ptr_ty()),
            binding("param_2", int_ty(32, true)),
        ],
        Vec::new(),
        int_ty(32, true),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("param_1".to_string())),
                    ty: int_ty(32, true),
                },
                rhs: HirExpr::Var("param_2".to_string()),
            },
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let ok_report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching_hir),
        &matching_hir,
        &AdmissibleCase {
            args: &[alias_addr, 0x1122_3344],
            initial_memory: &initial_memory,
        },
        &grounding,
    );
    assert_eq!(ok_report.outcome, VerifyOutcome::Equivalent { checked: 1 });
    // No live caller object can sit below the callee's entry SP natively.
    assert_eq!(ok_report.native_admissible_agreements(), 0);
    assert_eq!(ok_report.synthetic_agreements(), 1);
    assert!(
        ok_report.witnesses[0]
            .frame_audit
            .as_ref()
            .expect("audit")
            .aliased_input_addrs
            .contains(&alias_addr)
    );

    let buggy_hir = make_hir(
        "write_alias_dropped",
        vec![
            binding("param_1", ptr_ty()),
            binding("param_2", int_ty(32, true)),
        ],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let div_report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &PreHirFunction::default(),
        &buggy_hir,
        &AdmissibleCase {
            args: &[alias_addr, 0x1122_3344],
            initial_memory: &initial_memory,
        },
        &grounding,
    );
    assert!(
        matches!(div_report.outcome, VerifyOutcome::Diverged(_)),
        "dropped write through aliased frame pointer must diverge: {div_report:?}"
    );
}

/// 4. Partial byte store on explicit scratch buffer:
/// `mov byte ptr [rdi + 1], sil; mov eax, esi; ret`
/// Narrow 8-bit store agrees (`NativeAdmissible`); a wider 32-bit overwrite is caught.
#[test]
fn partial_byte_write_agrees_as_native_admissible_and_catches_wide_overwrite() {
    // 40 88 77 01    mov byte ptr [rdi + 1], sil
    // 89 f0          mov eax, esi
    // c3             ret
    let elf = build_x86_64_elf("partial_write", &[0x40, 0x88, 0x77, 0x01, 0x89, 0xf0, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let scratch_bytes = [0x10u8, 0x20, 0x30, 0x40, 0x50];
    let scratch = harness.install_scratch(&scratch_bytes).expect("scratch");
    let initial_memory: Vec<(u64, u8)> = scratch_bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| (scratch + i as u64, b))
        .collect();

    let matching_hir = make_hir(
        "partial_ok",
        vec![
            binding("param_1", ptr_ty()),
            binding("param_2", int_ty(32, true)),
        ],
        Vec::new(),
        int_ty(32, true),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::PtrOffset {
                        base: Box::new(HirExpr::Var("param_1".to_string())),
                        offset: 1,
                    }),
                    ty: int_ty(8, false),
                },
                rhs: HirExpr::Cast {
                    ty: int_ty(8, false),
                    expr: Box::new(HirExpr::Var("param_2".to_string())),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Var("param_2".to_string())),
                Default::default(),
            ),
        ],
    );
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let ok = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching_hir),
        &matching_hir,
        &AdmissibleCase {
            args: &[scratch, 0x1122_33a6],
            initial_memory: &initial_memory,
        },
        &grounding,
    );
    assert_eq!(ok.outcome, VerifyOutcome::Equivalent { checked: 1 });
    assert_eq!(ok.native_admissible_agreements(), 1);
    assert_eq!(ok.synthetic_agreements(), 0);

    let wide_hir = make_hir(
        "partial_overwide",
        vec![
            binding("param_1", ptr_ty()),
            binding("param_2", int_ty(32, true)),
        ],
        Vec::new(),
        int_ty(32, true),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::PtrOffset {
                        base: Box::new(HirExpr::Var("param_1".to_string())),
                        offset: 1,
                    }),
                    ty: int_ty(32, false),
                },
                rhs: HirExpr::Var("param_2".to_string()),
            },
            HirStmt::Return(
                Some(HirExpr::Var("param_2".to_string())),
                Default::default(),
            ),
        ],
    );
    let wide = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &PreHirFunction::default(),
        &wide_hir,
        &AdmissibleCase {
            args: &[scratch, 0x1122_33a6],
            initial_memory: &initial_memory,
        },
        &grounding,
    );
    assert!(
        matches!(wide.outcome, VerifyOutcome::Diverged(_)),
        "32-bit overwrite over 8-bit store must diverge: {wide:?}"
    );
    assert_eq!(wide.native_admissible_divergences().len(), 1);
}

/// 5. Invalid/unmapped pointer distinction between synthetic lazy-memory mode and
/// strict native-admissible mode.
#[test]
fn invalid_pointer_separates_synthetic_lazy_memory_from_native_fault() {
    // 8b 07    mov eax, dword ptr [rdi]
    // c3       ret
    let elf = build_x86_64_elf("deref_ptr", &[0x8b, 0x07, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");

    let deref_hir = make_hir(
        "deref_ok",
        vec![binding("param_1", ptr_ty())],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("param_1".to_string())),
                ty: int_ty(32, true),
            }),
            Default::default(),
        )],
    );

    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    // Synthetic mode materializes memory behind unmapped pointers, classifying
    // those agreements strictly as `SyntheticModel`.
    let synthetic = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&deref_hir),
        &deref_hir,
        &RunPlan {
            runs: 32,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert!(matches!(
        synthetic.outcome,
        VerifyOutcome::Inconclusive { ref reason } if reason.starts_with("partial sampled agreement:")
    ));
    assert!(synthetic.synthetic_agreements() > 0);
    assert_eq!(
        synthetic.synthetic_agreements(),
        synthetic.denominators.agreed_runs
    );
    assert_eq!(
        synthetic.native_admissible_agreements(),
        0,
        "random pointer dereferences must not claim native admissibility"
    );
    assert_eq!(synthetic.policy.items.len(), InitialStateDomain::ALL.len());
    assert!(
        synthetic
            .policy
            .items
            .iter()
            .any(|item| item.kind == ConstraintKind::SyntheticAssumption)
    );

    // Strict native mode refuses unmapped `0xdead_beef_0000`:
    // (a) buggy HIR returning 0 catches an asymmetric fault divergence;
    // (b) faithful deref HIR faults on both sides -> `Inconclusive`.
    let buggy_const_hir = make_hir(
        "deref_elided",
        vec![binding("param_1", ptr_ty())],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let asym = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&buggy_const_hir),
        &buggy_const_hir,
        &AdmissibleCase {
            args: &[0xdead_beef_0000],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(asym.outcome, VerifyOutcome::Diverged(_)),
        "eliding fault-inducing dereference must diverge: {asym:?}"
    );
    assert_eq!(asym.denominators.asymmetric_fault_runs, 1);
    assert!(
        asym.witnesses
            .iter()
            .any(|w| w.kind == WitnessKind::AsymmetricFault)
    );

    let both_fault = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&deref_hir),
        &deref_hir,
        &AdmissibleCase {
            args: &[0xdead_beef_0000],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(both_fault.outcome, VerifyOutcome::Inconclusive { .. }),
        "both sides faulting on unmapped pointer must report Inconclusive: {both_fault:?}"
    );
    assert_eq!(both_fault.denominators.unknown_runs, 1);
}

/// 5b. Only PreHIR reads synthetic lazy memory (HIR and the machine never touch
/// memory). The admissibility decision must see PreHIR's reads too: a run
/// whose agreement depended on synthetic bytes is `SyntheticModel`, never
/// `NativeAdmissible`.
#[test]
fn prehir_only_synthetic_read_is_not_native_admissible() {
    // 31 c0    xor eax, eax
    // c3       ret
    let elf = build_x86_64_elf("prehir_only_read", &[0x31, 0xc0, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");

    let hir = make_hir(
        "const_zero",
        vec![binding("param_1", ptr_ty())],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    // Same observable behaviour, but the dead load goes through lazy memory.
    let reading = make_hir(
        "const_zero_prehir",
        vec![binding("param_1", ptr_ty())],
        vec![binding("t", int_ty(32, true))],
        int_ty(32, true),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("t".to_string()),
                rhs: HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("param_1".to_string())),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&reading),
        &hir,
        &RunPlan {
            runs: 16,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Equivalent { .. }),
        "{report:?}"
    );
    assert!(report.synthetic_agreements() > 0, "{report:?}");
    assert_eq!(
        report.native_admissible_agreements(),
        0,
        "a PreHIR-only synthetic read must not be counted native-admissible: {report:?}"
    );
}

/// A loop that calls through a stub forever is stopped by the stubbed-call
/// budget, not left to burn the whole instruction budget.
#[test]
fn stubbed_call_budget_ends_a_call_loop_early() {
    // 0: e8 02 00 00 00   call 7
    // 5: eb f9            jmp 0
    // 7: c3               ret
    let elf = build_x86_64_elf(
        "call_loop",
        &[0xe8, 0x02, 0x00, 0x00, 0x00, 0xeb, 0xf9, 0xc3],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(500_000)).expect("harness");
    let bin = LoadedBinary::from_file(&elf.path).expect("load");
    let flow = call_sites(&bin, TEST_CODE_VADDR).expect("flow");
    let run = harness
        .call_stubbed(TEST_CODE_VADDR, &[], &flow, &|_| 0)
        .expect("run");
    assert!(
        matches!(
            run.end,
            fission_dir::emu_driver::StubbedEnd::Other(
                fission_dir::emu_driver::CallOutcome::HitBudget
            )
        ),
        "{:?}",
        run.end
    );
    assert_eq!(
        run.calls.len(),
        fission_dir::emu_driver::MAX_STUBBED_CALLS,
        "the stub budget, not the instruction budget, must end the loop"
    );
}

/// Stores a run made before it left the decoded code are not an observation of
/// a finished call: no written values are reported for a run that neither
/// returned nor stopped at a no-return call.
#[test]
fn a_run_that_leaves_decoded_code_reports_no_written_values() {
    // c7 07 34 12 00 00   mov dword ptr [rdi], 0x1234
    // b8 00 20 40 00      mov eax, 0x402000
    // ff e0               jmp rax            (outside the decoded flow)
    let elf = build_x86_64_elf(
        "leave_code",
        &[
            0xc7, 0x07, 0x34, 0x12, 0x00, 0x00, 0xb8, 0x00, 0x20, 0x40, 0x00, 0xff, 0xe0,
        ],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let scratch = harness.install_scratch(&[0u8; 8]).expect("scratch");
    let bin = LoadedBinary::from_file(&elf.path).expect("load");
    let flow = call_sites(&bin, TEST_CODE_VADDR).expect("flow");
    let run = harness
        .call_stubbed(TEST_CODE_VADDR, &[scratch], &flow, &|_| 0)
        .expect("run");
    assert!(
        matches!(
            run.end,
            fission_dir::emu_driver::StubbedEnd::LeftDecodedCode(0x40_2000)
        ),
        "{:?}",
        run.end
    );
    assert!(run.writes.is_empty(), "{:?}", run.writes);
    assert!(run.all_writes.is_empty(), "{:?}", run.all_writes);
}

/// A run that patches its own code and then executes the patch leaves a block
/// compiled from the patched bytes in the JIT cache. The next run starts from
/// the restored image, so it must not see that block.
#[test]
fn a_run_that_patches_its_code_leaves_no_stale_block_for_the_next_run() {
    // 00: 85 ff                   test edi, edi
    // 02: 74 09                   jz   0x0d
    // 04: c6 05 03 00 00 00 07    mov byte ptr [rip + 3], 7   ; patches the imm below
    // 0b: eb 00                   jmp  0x0d
    // 0d: b8 01 00 00 00          mov eax, 1
    // 12: c3                      ret
    let elf = build_x86_64_elf(
        "smc_stale",
        &[
            0x85, 0xff, 0x74, 0x09, 0xc6, 0x05, 0x03, 0x00, 0x00, 0x00, 0x07, 0xeb, 0x00, 0xb8,
            0x01, 0x00, 0x00, 0x00, 0xc3,
        ],
    );
    // Make the segment RWX (PF_R | PF_W | PF_X): a code page that can be written.
    let mut image = std::fs::read(&elf.path).expect("read ELF");
    image[64 + 4] = 7;
    std::fs::write(&elf.path, &image).expect("rewrite ELF");
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let bin = LoadedBinary::from_file(&elf.path).expect("load");
    let flow = call_sites(&bin, TEST_CODE_VADDR).expect("flow");
    let returned = |harness: &mut EmulatorHarness, arg: u64| match harness
        .call_stubbed(TEST_CODE_VADDR, &[arg], &flow, &|_| 0)
        .expect("run")
        .end
    {
        fission_dir::emu_driver::StubbedEnd::Returned(v) => v & 0xffff_ffff,
        other => panic!("expected a return, got {other:?}"),
    };
    assert_eq!(returned(&mut harness, 1), 7, "the patched immediate runs");
    assert_eq!(
        returned(&mut harness, 0),
        1,
        "a fresh run executes the original image, not the previous run's patched block"
    );
}

/// 6. Modeled vs. unmodeled call handling:
/// Modeled stubbed calls classify as `SyntheticModel` (never `NativeAdmissible`);
/// missing call flow reports `Unsupported` and counts skipped runs accurately.
#[test]
fn modeled_calls_stay_synthetic_and_unmodeled_calls_report_skipped_denominator() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let address = symbol_address(&binary, "reload_after_call");
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "reload_after_call".to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");

    let modeled = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: 16,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert_eq!(modeled.outcome, VerifyOutcome::Equivalent { checked: 16 });
    assert_eq!(modeled.synthetic_agreements(), 16);
    assert_eq!(modeled.native_admissible_agreements(), 0);
    assert!(
        modeled
            .witnesses
            .iter()
            .all(|w| w.stub_summary.calls_intercepted > 0)
    );

    let unmodeled_grounding = Grounding {
        flow: None,
        ..grounding.clone()
    };
    let unmodeled = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: 8,
            ..RunPlan::default()
        },
        &unmodeled_grounding,
    );
    assert!(matches!(unmodeled.outcome, VerifyOutcome::Unsupported(_)));
    assert_eq!(unmodeled.denominators.planned_runs, 8);
    assert_eq!(unmodeled.denominators.checked_runs, 0);
    assert_eq!(unmodeled.denominators.skipped_interpreter_errors, 8);
    assert!(!unmodeled.unresolved_effects.is_empty());
}

/// A suite whose every run exhausts the emulator's step budget stops after
/// [`BUDGET_STOP_RUNS`] runs and says so; one whose runs finish runs every
/// planned run.
#[test]
fn a_suite_that_only_exhausts_budgets_stops_early_and_reports_it() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let start_addr = symbol_address(&binary, "_start");
    let mut harness = EmulatorHarness::build(&path, Some(5_000)).expect("harness");
    let fake_hir = make_hir(
        "_start",
        Vec::new(),
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let grounding = leaf_grounding(&path, start_addr, BTreeMap::new());
    let planned = 4 * BUDGET_STOP_RUNS;
    let report = check_ground_truth_report(
        &mut harness,
        start_addr,
        &PreHirFunction::default(),
        &fake_hir,
        &RunPlan {
            runs: planned,
            ..RunPlan::default()
        },
        &grounding,
    );
    let d = &report.denominators;
    assert!(
        matches!(&report.outcome, VerifyOutcome::Inconclusive { reason } if reason.contains("stopped early")),
        "a suite that never finishes a run is inconclusive and says it stopped: {:?}",
        report.outcome
    );
    assert_eq!(d.attempted_runs, BUDGET_STOP_RUNS, "{d:?}");
    assert_eq!(d.unknown_runs, BUDGET_STOP_RUNS, "{d:?}");
    assert_eq!(d.budget_stopped_runs, planned - BUDGET_STOP_RUNS, "{d:?}");
    assert_eq!(d.consistency_error(), None);
    assert!(
        report
            .unresolved_effects
            .iter()
            .any(|e| e.description.contains("not attempted")),
        "the report must say runs were not attempted: {:?}",
        report.unresolved_effects
    );
    assert_denominators_consistent(&report);

    // Control: a plan no longer than the stop threshold runs every run.
    let short = check_ground_truth_report(
        &mut harness,
        start_addr,
        &PreHirFunction::default(),
        &fake_hir,
        &RunPlan {
            runs: BUDGET_STOP_RUNS,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert_eq!(short.denominators.attempted_runs, BUDGET_STOP_RUNS);
    assert_eq!(short.denominators.budget_stopped_runs, 0);
    assert_denominators_consistent(&short);

    // Control: runs that finish are all attempted and checked.
    // 89 f8    mov eax, edi
    // c3       ret
    let id_elf = build_x86_64_elf("budget_stop_identity", &[0x89, 0xf8, 0xc3]);
    let id_grounding = leaf_grounding(&id_elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let mut id_harness = EmulatorHarness::build(&id_elf.path, Some(50_000)).expect("harness");
    let id_hir = make_hir(
        "identity",
        vec![binding("param_1", int_ty(32, true))],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Var("param_1".to_string())),
            Default::default(),
        )],
    );
    let id_report = check_ground_truth_report(
        &mut id_harness,
        TEST_CODE_VADDR,
        &to_prehir(&id_hir),
        &id_hir,
        &RunPlan {
            runs: planned,
            ..RunPlan::default()
        },
        &id_grounding,
    );
    assert!(
        matches!(id_report.outcome, VerifyOutcome::Equivalent { .. }),
        "{:?}",
        id_report.outcome
    );
    assert_eq!(id_report.denominators.attempted_runs, planned);
    assert_eq!(id_report.denominators.budget_stopped_runs, 0);
    assert_denominators_consistent(&id_report);
}

/// 7. Termination / fault mismatch:
/// Non-terminating loop (`HitBudget`) and integer divide-by-zero vs. returning HIR.
/// Neither is agreement; neither is a sound counterexample either.
#[test]
fn termination_and_arithmetic_fault_mismatches_never_silently_pass() {
    // 7a. Infinite loop `_start` (`HitBudget`) vs corrupted HIR returning 0.
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let start_addr = symbol_address(&binary, "_start");
    let mut harness = EmulatorHarness::build(&path, Some(5_000)).expect("harness");
    let fake_hir = make_hir(
        "_start",
        Vec::new(),
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let start_grounding = leaf_grounding(&path, start_addr, BTreeMap::new());
    let loop_report = check_admissible_case(
        &mut harness,
        start_addr,
        &PreHirFunction::default(),
        &fake_hir,
        &AdmissibleCase {
            args: &[],
            initial_memory: &[],
        },
        &start_grounding,
    );
    // The emulator's step budget is a resource limit, not evidence that the
    // machine never returns: the run is neither agreement nor a divergence.
    assert!(
        matches!(loop_report.outcome, VerifyOutcome::Inconclusive { .. }),
        "HitBudget vs returning HIR must be inconclusive, never Equivalent: {loop_report:?}"
    );
    assert_eq!(loop_report.denominators.asymmetric_fault_runs, 0);
    assert_eq!(loop_report.denominators.unknown_runs, 1);
    assert!(
        loop_report
            .witnesses
            .iter()
            .any(|w| w.kind == WitnessKind::Unknown
                && w.machine_termination == TerminationKind::HitBudget)
    );
    assert_denominators_consistent(&loop_report);

    // 7b. `idiv esi`: divide by zero in HIR traps (`TerminationKind::Trap`),
    // while `fission-emulator`'s `IntSDiv` returns 0 without raising SIGFPE --
    // the verifier explicitly catches this asymmetric trap rather than skipping it.
    // 89 f8    mov eax, edi
    // 99       cdq
    // f7 fe    idiv esi
    // c3       ret
    let div_elf = build_x86_64_elf("idiv_zero", &[0x89, 0xf8, 0x99, 0xf7, 0xfe, 0xc3]);
    let div_grounding = leaf_grounding(&div_elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let mut div_harness = EmulatorHarness::build(&div_elf.path, Some(50_000)).expect("harness");

    let faithful_div_hir = make_hir(
        "div_faithful",
        vec![
            binding("param_1", int_ty(32, true)),
            binding("param_2", int_ty(32, true)),
        ],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Div,
                lhs: Box::new(HirExpr::Var("param_1".to_string())),
                rhs: Box::new(HirExpr::Var("param_2".to_string())),
                ty: int_ty(32, true),
            }),
            Default::default(),
        )],
    );
    let div_prehir = to_prehir(&faithful_div_hir);
    let div_trap = check_admissible_case(
        &mut div_harness,
        TEST_CODE_VADDR,
        &div_prehir,
        &faithful_div_hir,
        &AdmissibleCase {
            args: &[10, 0],
            initial_memory: &[],
        },
        &div_grounding,
    );
    // The tree is a faithful translation: natively `idiv` by zero raises #DE
    // too. The emulator does not model that trap, so the machine side's
    // "return" is not evidence against the tree.
    assert!(
        matches!(div_trap.outcome, VerifyOutcome::Inconclusive { .. }),
        "HIR division-by-zero trap vs unmodeled machine trap must be inconclusive: {div_trap:?}"
    );
    assert_eq!(div_trap.denominators.asymmetric_fault_runs, 0);
    assert!(
        div_trap
            .witnesses
            .iter()
            .any(|w| w.kind == WitnessKind::Unknown
                && matches!(w.hir_termination, TerminationKind::Trap(_)))
    );
    assert_denominators_consistent(&div_trap);

    let nonzero_div = check_admissible_case(
        &mut div_harness,
        TEST_CODE_VADDR,
        &div_prehir,
        &faithful_div_hir,
        &AdmissibleCase {
            args: &[42, 6],
            initial_memory: &[],
        },
        &div_grounding,
    );
    assert_eq!(
        nonzero_div.outcome,
        VerifyOutcome::Equivalent { checked: 1 }
    );
    assert_eq!(nonzero_div.native_admissible_agreements(), 1);
}

#[test]
fn declared_x87_return_cannot_validate_as_a_bare_return() {
    // fld1; ret. The 80-bit value is returned in ST0.
    let elf = build_x86_64_elf("x87_return", &[0xd9, 0xe8, 0xc3]);
    let mut hir = make_hir(
        "x87_return",
        Vec::new(),
        Vec::new(),
        NirType::Unknown,
        vec![HirStmt::Return(None, Default::default())],
    );
    hir.surface_return_type_name = Some("long double".to_string());
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &AdmissibleCase {
            args: &[],
            initial_memory: &[],
        },
        &leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new()),
    );
    assert_eq!(report.outcome.category(), "unsupported", "{report:?}");
    assert_eq!(report.denominators.checked_runs, 0);
    assert_denominators_consistent(&report);
}

#[test]
fn verification_keeps_reordered_parameters_in_their_abi_slots() {
    // mov eax, edi; ret
    let elf = build_x86_64_elf("reordered_params", &[0x89, 0xf8, 0xc3]);
    let mut first = binding("first", int_ty(32, true));
    first.origin = Some(NirBindingOrigin::ParamIndex(0));
    let mut second = binding("second", int_ty(32, true));
    second.origin = Some(NirBindingOrigin::ParamIndex(1));
    let hir = make_hir(
        "returns_first_abi_slot",
        vec![second, first],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Var("first".to_string())),
            Default::default(),
        )],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &AdmissibleCase {
            args: &[42, 7],
            initial_memory: &[],
        },
        &leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new()),
    );
    assert_eq!(report.outcome, VerifyOutcome::Equivalent { checked: 1 });
    assert_denominators_consistent(&report);
}

#[test]
fn invalid_instruction_cannot_return_through_the_sentinel() {
    // mov eax, 7; ud2; ret. At UD2, the guest cannot reach the RET.
    let trapping = build_x86_64_elf("invalid_instruction", &[0xb8, 7, 0, 0, 0, 0x0f, 0x0b, 0xc3]);
    let returning = build_x86_64_elf("return_seven", &[0xb8, 7, 0, 0, 0, 0xc3]);
    let mut trapping_harness = EmulatorHarness::build(&trapping.path, Some(128)).expect("harness");
    let err = trapping_harness
        .call(TEST_CODE_VADDR, &[])
        .expect_err("UD2 must trap");
    assert_eq!(
        err.downcast_ref::<GuestTrap>(),
        Some(&GuestTrap::InvalidInstruction {
            pc: TEST_CODE_VADDR + 5
        })
    );

    let hir = make_hir(
        "return_seven",
        Vec::new(),
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(7, int_ty(32, true))),
            Default::default(),
        )],
    );
    let prehir = to_prehir(&hir);
    let plan = RunPlan {
        runs: 1,
        ..RunPlan::default()
    };
    let mismatch = check_ground_truth_report(
        &mut trapping_harness,
        TEST_CODE_VADDR,
        &prehir,
        &hir,
        &plan,
        &leaf_grounding(&trapping.path, TEST_CODE_VADDR, BTreeMap::new()),
    );
    assert!(
        matches!(mismatch.outcome, VerifyOutcome::Diverged(_)),
        "{mismatch:?}"
    );
    assert_eq!(mismatch.denominators.asymmetric_fault_runs, 1);
    assert_eq!(mismatch.denominators.skipped_emulator_errors, 0);
    assert_denominators_consistent(&mismatch);

    let mut returning_harness =
        EmulatorHarness::build(&returning.path, Some(128)).expect("harness");
    let control = check_ground_truth_report(
        &mut returning_harness,
        TEST_CODE_VADDR,
        &prehir,
        &hir,
        &plan,
        &leaf_grounding(&returning.path, TEST_CODE_VADDR, BTreeMap::new()),
    );
    assert_eq!(control.outcome, VerifyOutcome::Equivalent { checked: 1 });
}

/// 8. Independent native replay witness on pure fixture function + AssuranceReport
/// non-overstatement contract + skipped/unknown denominators.
#[test]
fn native_replay_assurance_contract_and_denominators_are_preserved() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let facts = FactStore::from_binary(&binary);

    // 8a. Native replay of `pick(true, 42)` and synthetic sweep of `pick`.
    let pick_addr = symbol_address(&binary, "pick");
    let pick_pair = decompile_one(
        &binary,
        &facts,
        &FunctionInfo {
            name: "pick".to_string(),
            address: pick_addr,
            ..Default::default()
        },
    )
    .expect("decompile pick");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    let native_pick = check_admissible_case(
        &mut harness,
        pick_addr,
        &pick_pair.prehir,
        &pick_pair.hir,
        &AdmissibleCase {
            args: &[0, 42],
            initial_memory: &[],
        },
        &Grounding::for_function(&binary, pick_addr, &pick_pair),
    );
    assert_eq!(
        native_pick.outcome,
        VerifyOutcome::Equivalent { checked: 1 }
    );
    assert_eq!(native_pick.native_admissible_agreements(), 1);
    let assurance = native_pick
        .to_assurance_report(dummy_foundation(pick_addr))
        .expect("assurance");
    assert!(!assurance.is_proven());
    assert!(!assurance.is_unconditionally_proven());
    assert!(assurance.is_sampled_only());
    assert!(assurance.is_trace_only());

    // 8b. Denominator accounting on `first_plus_fourth` (top-page skipped runs)
    // and `read_garbage` (`unknown_runs` on undefined reads).
    let fpf_addr = symbol_address(&binary, "first_plus_fourth");
    let fpf_pair = decompile_one(
        &binary,
        &facts,
        &FunctionInfo {
            name: "first_plus_fourth".to_string(),
            address: fpf_addr,
            ..Default::default()
        },
    )
    .expect("decompile first_plus_fourth");
    let fpf_report = check_ground_truth_report(
        &mut harness,
        fpf_addr,
        &fpf_pair.prehir,
        &fpf_pair.hir,
        &RunPlan {
            runs: 32,
            ..RunPlan::default()
        },
        &Grounding::for_function(&binary, fpf_addr, &fpf_pair),
    );
    assert!(matches!(
        fpf_report.outcome,
        VerifyOutcome::Inconclusive { ref reason } if reason.starts_with("partial sampled agreement:")
    ));
    assert_eq!(fpf_report.denominators.planned_runs, 32);
    assert!(fpf_report.denominators.skipped_emulator_errors > 0);
    assert_eq!(
        fpf_report.denominators.agreed_runs + fpf_report.denominators.skipped_emulator_errors,
        32
    );
    assert!(!fpf_report.unresolved_effects.is_empty());

    let rg_addr = symbol_address(&binary, "read_garbage");
    let rg_pair = decompile_one(
        &binary,
        &facts,
        &FunctionInfo {
            name: "read_garbage".to_string(),
            address: rg_addr,
            ..Default::default()
        },
    )
    .expect("decompile read_garbage");
    let rg_report = check_ground_truth_report(
        &mut harness,
        rg_addr,
        &rg_pair.prehir,
        &rg_pair.hir,
        &RunPlan {
            runs: 16,
            ..RunPlan::default()
        },
        &Grounding::for_function(&binary, rg_addr, &rg_pair),
    );
    assert!(matches!(
        rg_report.outcome,
        VerifyOutcome::Inconclusive { .. }
    ));
    assert_eq!(rg_report.denominators.checked_runs, 0);
    assert_eq!(rg_report.denominators.unknown_runs, 16);

    // 8c. Win64 `clamp` preserves 32-byte shadow-space exclusion while keeping
    // the return address slot and caller stack args unexcluded.
    let win_path = win64_fixture();
    let win_bin = LoadedBinary::from_file(&win_path).expect("load pe");
    let win_facts = FactStore::from_binary(&win_bin);
    let clamp_addr = symbol_address(&win_bin, "clamp");
    let clamp_pair = decompile_one(
        &win_bin,
        &win_facts,
        &FunctionInfo {
            name: "clamp".to_string(),
            address: clamp_addr,
            ..Default::default()
        },
    )
    .expect("decompile clamp");
    let mut win_harness = EmulatorHarness::build(&win_path, Some(200_000)).expect("pe harness");
    let clamp_report = check_ground_truth_report(
        &mut win_harness,
        clamp_addr,
        &clamp_pair.prehir,
        &clamp_pair.hir,
        &RunPlan {
            runs: 32,
            ..RunPlan::default()
        },
        &Grounding::for_function(&win_bin, clamp_addr, &clamp_pair),
    );
    assert_eq!(
        clamp_report.outcome,
        VerifyOutcome::Equivalent { checked: 32 }
    );
    let clamp_audit = clamp_report.witnesses[0]
        .frame_audit
        .as_ref()
        .expect("clamp frame audit");
    assert_eq!(
        clamp_audit.spec.abi_home_space.end - clamp_audit.spec.abi_home_space.start,
        32
    );
    assert!(!clamp_audit.spec.is_excluded(clamp_audit.spec.entry_sp));
}

// ---------------------------------------------------------------------------
// Escaped / aliased frame objects: the observable region is the whole object
// with known bounds, never a fixed window after the pointer (#1332 review).
// ---------------------------------------------------------------------------

/// Every attempted run lands in exactly one terminal bucket, and every checked
/// run in exactly one verdict bucket.
fn assert_denominators_consistent(report: &fission_dir::GroundTruthReport) {
    let d = &report.denominators;
    assert_eq!(
        d.attempted_runs,
        d.checked_runs + d.unknown_runs + d.skipped_interpreter_errors + d.skipped_emulator_errors,
        "attempted runs must partition into checked/unknown/skipped: {d:?}"
    );
    assert_eq!(
        d.checked_runs,
        d.agreed_runs + d.diverged_runs + d.suspect_runs + d.asymmetric_fault_runs,
        "checked runs must partition into agreed/diverged/suspect/asymmetric: {d:?}"
    );
    assert_eq!(
        d.agreed_runs,
        d.native_admissible_runs + d.synthetic_model_runs,
        "agreed runs must be classified native or synthetic: {d:?}"
    );
    assert!(d.unjustified_frame_runs <= d.unknown_runs, "{d:?}");
    assert!(d.attempted_runs <= d.planned_runs, "{d:?}");
    if d.budget_stopped_runs > 0 {
        assert_eq!(
            d.attempted_runs + d.budget_stopped_runs,
            d.planned_runs,
            "{d:?}"
        );
    }
}

fn aggregate_ty(size: u32) -> NirType {
    NirType::Aggregate {
        size,
        fields: Vec::new(),
    }
}

fn store_i32_at(base: HirExpr, offset: i64, value: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::PtrOffset {
                base: Box::new(base),
                offset,
            }),
            ty: int_ty(32, true),
        },
        rhs: value,
    }
}

fn call_stmt(site: u64, args: Vec<HirExpr>) -> HirStmt {
    HirStmt::Expr(
        HirExpr::Call {
            origin: Some(fission_midend_core::ir::CallOrigin {
                instruction_address: site,
                pcode_sequence: 0,
            }),
            target: "callee".to_string(),
            args,
            ty: int_ty(32, true),
        },
        Default::default(),
    )
}

fn local(name: &str) -> HirExpr {
    HirExpr::AddressOfLocal(name.to_string())
}

/// A returned pointer to the start of a 128-byte local; the machine stores at
/// `ptr + 64` -- the first byte past the old fixed 64-byte check window.
/// `mov [rsp-0x40], edi; lea rax, [rsp-0x80]; ret`
#[test]
fn returned_frame_pointer_difference_at_plus_64_is_caught() {
    let elf = build_x86_64_elf(
        "escape_plus_64",
        &[
            0x89, 0x7c, 0x24, 0xc0, // mov [rsp-0x40], edi
            0x48, 0x8d, 0x44, 0x24, 0x80, // lea rax, [rsp-0x80]
            0xc3, // ret
        ],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    // buf = [entry_sp - 0x80, entry_sp) = cfa - 0x88 on SysV x86-64.
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x88)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    let params = vec![binding("param_1", int_ty(32, true))];
    let locals = vec![binding("buf", aggregate_ty(128))];
    let case = AdmissibleCase {
        args: &[0x1234_5678],
        initial_memory: &[],
    };

    // The tree stores the wrong value at +64.
    let wrong = make_hir(
        "escape_plus_64_wrong",
        params.clone(),
        locals.clone(),
        ptr_ty(),
        vec![
            store_i32_at(local("buf"), 64, HirExpr::Const(7, int_ty(32, true))),
            HirStmt::Return(Some(local("buf")), Default::default()),
        ],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&wrong),
        &wrong,
        &case,
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "a wrong store at +64 inside the escaped object must be compared: {:?}",
        report.outcome
    );
    assert_denominators_consistent(&report);

    // The tree drops the store at +64.
    let dropped = make_hir(
        "escape_plus_64_dropped",
        params.clone(),
        locals.clone(),
        ptr_ty(),
        vec![HirStmt::Return(Some(local("buf")), Default::default())],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&dropped),
        &dropped,
        &case,
        &grounding,
    );
    match &report.outcome {
        VerifyOutcome::Inconclusive { reason } => assert!(
            reason.contains("escaped frame object byte"),
            "the +64 difference must be seen: {reason}"
        ),
        other => panic!("dropped store at +64 must be inconclusive: {other:?}"),
    }
    assert_denominators_consistent(&report);

    let matching = make_hir(
        "escape_plus_64_ok",
        params,
        locals,
        ptr_ty(),
        vec![
            store_i32_at(local("buf"), 64, HirExpr::Var("param_1".to_string())),
            HirStmt::Return(Some(local("buf")), Default::default()),
        ],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching),
        &matching,
        &case,
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Inconclusive { .. }),
        "a returned frame pointer never yields Equivalent: {:?}",
        report.outcome
    );
    assert_eq!(report.denominators.unjustified_frame_runs, 1);
    assert_denominators_consistent(&report);
}

/// A returned interior pointer (`buf + 0x40`); the machine stores at
/// `ptr - 8`, a negative offset inside the same object.
/// `mov [rsp-0x48], edi; lea rax, [rsp-0x40]; ret`
#[test]
fn returned_interior_frame_pointer_negative_offset_difference_is_caught() {
    let elf = build_x86_64_elf(
        "escape_negative",
        &[
            0x89, 0x7c, 0x24, 0xb8, // mov [rsp-0x48], edi
            0x48, 0x8d, 0x44, 0x24, 0xc0, // lea rax, [rsp-0x40]
            0xc3, // ret
        ],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x88)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    // The tree stores the wrong value at `ptr - 8`.
    let buggy = make_hir(
        "escape_negative_buggy",
        vec![binding("param_1", int_ty(32, true))],
        vec![binding("buf", aggregate_ty(128))],
        ptr_ty(),
        vec![
            store_i32_at(local("buf"), 0x38, HirExpr::Const(7, int_ty(32, true))),
            HirStmt::Return(
                Some(HirExpr::PtrOffset {
                    base: Box::new(local("buf")),
                    offset: 0x40,
                }),
                Default::default(),
            ),
        ],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&buggy),
        &buggy,
        &AdmissibleCase {
            args: &[0x1234_5678],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "a store below an escaped interior pointer must be compared: {:?}",
        report.outcome
    );
    assert_denominators_consistent(&report);
}

/// A frame object passed to a callee is observable by that callee; a store
/// into it after the call (at +64) that the tree drops must not pass as
/// `Equivalent`.
#[test]
fn frame_object_passed_to_callee_is_compared_in_full() {
    // 0x00 sub rsp, 0x88 / 0x07 lea rdi, [rsp+8] / 0x0c call 0x23
    // 0x11 mov dword [rsp+0x48], 42 / 0x19 xor eax, eax / 0x1b add rsp, 0x88
    // 0x22 ret / 0x23 callee: ret
    let code = [
        0x48, 0x81, 0xec, 0x88, 0x00, 0x00, 0x00, // sub rsp, 0x88
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+8]
        0xe8, 0x12, 0x00, 0x00, 0x00, // call +0x12 -> 0x23
        0xc7, 0x44, 0x24, 0x48, 0x2a, 0x00, 0x00, 0x00, // mov dword [rsp+0x48], 42
        0x31, 0xc0, // xor eax, eax
        0x48, 0x81, 0xc4, 0x88, 0x00, 0x00, 0x00, // add rsp, 0x88
        0xc3, // ret
        0xc3, // callee: ret
    ];
    let elf = build_x86_64_elf("passed_to_callee", &code);
    let call_site = TEST_CODE_VADDR + 0x0c;
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    // buf = [rsp+8, rsp+0x88) = [entry_sp - 0x80, entry_sp) = cfa - 0x88.
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x88)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    assert!(
        grounding
            .flow
            .as_ref()
            .is_some_and(|flow| flow.calls.contains_key(&call_site)),
        "fixture call must be decoded: {:?}",
        grounding.flow
    );
    let plan = RunPlan {
        runs: 4,
        ..RunPlan::default()
    };

    let buggy = make_hir(
        "passed_buggy",
        Vec::new(),
        vec![binding("buf", aggregate_ty(128))],
        int_ty(32, true),
        vec![
            call_stmt(call_site, vec![local("buf")]),
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&buggy),
        &buggy,
        &plan,
        &grounding,
    );
    match &report.outcome {
        VerifyOutcome::Inconclusive { reason } => assert!(
            reason.contains("escaped frame object byte"),
            "the dropped store must be seen: {reason}"
        ),
        other => panic!(
            "a dropped store into a frame object a callee received must never pass: {other:?}"
        ),
    }
    assert_denominators_consistent(&report);

    let wrong = make_hir(
        "passed_wrong",
        Vec::new(),
        vec![binding("buf", aggregate_ty(128))],
        int_ty(32, true),
        vec![
            call_stmt(call_site, vec![local("buf")]),
            store_i32_at(local("buf"), 64, HirExpr::Const(43, int_ty(32, true))),
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&wrong),
        &wrong,
        &plan,
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "a wrong store into a frame object a callee received must diverge: {:?}",
        report.outcome
    );
    assert_denominators_consistent(&report);

    let matching = make_hir(
        "passed_ok",
        Vec::new(),
        vec![binding("buf", aggregate_ty(128))],
        int_ty(32, true),
        vec![
            call_stmt(call_site, vec![local("buf")]),
            store_i32_at(local("buf"), 64, HirExpr::Const(42, int_ty(32, true))),
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching),
        &matching,
        &plan,
        &grounding,
    );
    assert_eq!(report.outcome, VerifyOutcome::Equivalent { checked: 4 });
    assert_denominators_consistent(&report);
}

/// A frame pointer passed to 17 callees and then stored to caller-visible
/// memory. The store is an unjustified escape no matter how many callee
/// escapes were seen first; a sample cap must not hide it.
#[test]
fn stored_frame_pointer_is_detected_after_many_callee_escapes() {
    const CALLS: usize = 17;
    let mut code = vec![
        0x53, // push rbx
        0x48, 0x89, 0xf3, // mov rbx, rsi
        0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, // sub rsp, 0x80
    ];
    let call_block_start = code.len();
    let tail_len = 4 + 3 + 2 + 7 + 1 + 1;
    let callee_off = call_block_start + CALLS * 9 + tail_len;
    let mut sites = Vec::new();
    for _ in 0..CALLS {
        code.extend_from_slice(&[0x48, 0x8d, 0x3c, 0x24]); // lea rdi, [rsp]
        let site = code.len();
        let rel = (callee_off as i64 - (site as i64 + 5)) as i32;
        code.push(0xe8);
        code.extend_from_slice(&rel.to_le_bytes());
        sites.push(TEST_CODE_VADDR + site as u64);
    }
    code.extend_from_slice(&[0x48, 0x8d, 0x3c, 0x24]); // lea rdi, [rsp]
    code.extend_from_slice(&[0x48, 0x89, 0x3b]); // mov [rbx], rdi
    code.extend_from_slice(&[0x31, 0xc0]); // xor eax, eax
    code.extend_from_slice(&[0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00]); // add rsp, 0x80
    code.push(0x5b); // pop rbx
    code.push(0xc3); // ret
    assert_eq!(code.len(), callee_off);
    code.push(0xc3); // callee: ret

    let elf = build_x86_64_elf("stored_after_many_calls", &code);
    let mut harness = EmulatorHarness::build(&elf.path, Some(200_000)).expect("harness");
    // buf = [entry_sp - 0x88, entry_sp - 0x08) = cfa - 0x90.
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x90)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    let mut body: Vec<HirStmt> = sites
        .iter()
        .map(|&site| call_stmt(site, vec![local("buf")]))
        .collect();
    body.push(HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::Var("param_2".to_string())),
            ty: ptr_ty(),
        },
        rhs: local("buf"),
    });
    body.push(HirStmt::Return(
        Some(HirExpr::Const(0, int_ty(32, true))),
        Default::default(),
    ));
    let hir = make_hir(
        "stored_after_many_calls",
        vec![binding("param_2", ptr_ty())],
        vec![binding("buf", aggregate_ty(128))],
        int_ty(32, true),
        body,
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &RunPlan {
            runs: 4,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Inconclusive { .. }),
        "a frame pointer stored to caller-visible memory must never pass: {:?}",
        report.outcome
    );
    // Runs whose synthetic pointer lands on an unmappable page are skipped;
    // every run that executed is unjustified, none agreed.
    assert!(report.denominators.unjustified_frame_runs > 0);
    assert_eq!(
        report.denominators.unjustified_frame_runs,
        report.denominators.unknown_runs
    );
    assert_eq!(report.denominators.agreed_runs, 0);
    let audit = report.witnesses[0].frame_audit.as_ref().expect("audit");
    assert!(
        audit
            .escaped_frame_pointers
            .iter()
            .any(|e| matches!(e, EscapedFramePointer::StoredExternally { .. })),
        "stored escape must be recorded: {audit:?}"
    );
    assert_denominators_consistent(&report);
}

/// An input pointer into the callee's private frame (not a state a native
/// caller can produce) with a declared 0x130-byte caller object; the machine
/// stores at `ptr + 0x12c`, past the old fixed 256-byte alias window.
/// `mov [rdi+0x12c], esi; xor eax, eax; ret`
#[test]
fn aliased_input_object_is_observable_past_a_fixed_window() {
    let elf = build_x86_64_elf(
        "alias_past_window",
        &[
            0x89, 0xb7, 0x2c, 0x01, 0x00, 0x00, // mov [rdi+0x12c], esi
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
        ],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    harness
        .begin_native_run(TEST_CODE_VADDR, &[0, 0])
        .expect("probe sp");
    let cfa = harness.cfa().expect("cfa");
    let alias_addr = cfa - 8 - 0x400;
    let initial_memory: Vec<(u64, u8)> = (0..0x130).map(|i| (alias_addr + i, 0u8)).collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let params = vec![
        binding("param_1", ptr_ty()),
        binding("param_2", int_ty(32, true)),
    ];
    let case = AdmissibleCase {
        args: &[alias_addr, 0x1122_3344],
        initial_memory: &initial_memory,
    };

    let buggy = make_hir(
        "alias_past_window_buggy",
        params.clone(),
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, true))),
            Default::default(),
        )],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&buggy),
        &buggy,
        &case,
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "a dropped store at +0x12c into the declared aliased object must diverge: {:?}",
        report.outcome
    );
    assert_denominators_consistent(&report);

    let matching = make_hir(
        "alias_past_window_ok",
        params,
        Vec::new(),
        int_ty(32, true),
        vec![
            store_i32_at(
                HirExpr::Var("param_1".to_string()),
                0x12c,
                HirExpr::Var("param_2".to_string()),
            ),
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&matching),
        &matching,
        &case,
        &grounding,
    );
    assert_eq!(report.outcome, VerifyOutcome::Equivalent { checked: 1 });
    assert_eq!(
        report.native_admissible_agreements(),
        0,
        "a caller object below the callee's entry SP is not a native state"
    );
    assert_eq!(report.synthetic_agreements(), 1);
    assert_denominators_consistent(&report);
}

/// The machine clobbers callee-saved `rbx`; the scope says callee-saved state
/// is checked, so the run cannot count as agreement.
/// `mov ebx, edi; mov eax, edi; ret`
#[test]
fn callee_saved_clobber_is_never_counted_as_agreement() {
    let elf = build_x86_64_elf("clobber_rbx", &[0x89, 0xfb, 0x89, 0xf8, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let hir = make_hir(
        "clobber_rbx",
        vec![binding("param_1", int_ty(32, true))],
        Vec::new(),
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Var("param_1".to_string())),
            Default::default(),
        )],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &AdmissibleCase {
            args: &[0x55],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Inconclusive { .. }),
        "an ABI violation must not be reported as agreement: {:?}",
        report.outcome
    );
    assert_eq!(report.denominators.agreed_runs, 0);
    assert_denominators_consistent(&report);
}

/// The ordinary ground-truth path must check ABI-preserved MXCSR control
/// bits, but not reject a callee for changing volatile FP exception status.
#[test]
fn mxcsr_control_clobber_is_not_agreement_but_status_is_volatile() {
    for (tag, mxcsr, control_changed) in [
        ("mxcsr_control", 0x3f80u32, true),
        ("mxcsr_status", 0x1f81u32, false),
    ] {
        // sub rsp,8; mov dword ptr [rsp],imm32; ldmxcsr [rsp];
        // add rsp,8; mov eax,edi; ret
        let mut code = vec![0x48, 0x83, 0xec, 0x08, 0xc7, 0x04, 0x24];
        code.extend(mxcsr.to_le_bytes());
        code.extend([
            0x0f, 0xae, 0x14, 0x24, 0x48, 0x83, 0xc4, 0x08, 0x89, 0xf8, 0xc3,
        ]);
        let elf = build_x86_64_elf(tag, &code);
        let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
        let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
        let hir = make_hir(
            tag,
            vec![binding("param_1", int_ty(32, true))],
            Vec::new(),
            int_ty(32, true),
            vec![HirStmt::Return(
                Some(HirExpr::Var("param_1".to_string())),
                Default::default(),
            )],
        );
        let report = check_admissible_case(
            &mut harness,
            TEST_CODE_VADDR,
            &to_prehir(&hir),
            &hir,
            &AdmissibleCase {
                args: &[0x55],
                initial_memory: &[],
            },
            &grounding,
        );
        if control_changed {
            assert!(matches!(report.outcome, VerifyOutcome::Inconclusive { .. }));
            assert_eq!(report.denominators.abi_violation_runs, 1);
            assert_eq!(report.denominators.agreed_runs, 0);
        } else {
            assert_eq!(report.outcome, VerifyOutcome::Equivalent { checked: 1 });
            assert_eq!(report.denominators.abi_violation_runs, 0);
        }
        assert_denominators_consistent(&report);
    }
}

/// The tree reads a frame byte nothing wrote while the machine does not: a
/// divergence, and it must be counted as one.
/// `mov eax, edi; ret`
#[test]
fn undefined_read_divergence_is_counted_as_diverged() {
    let elf = build_x86_64_elf("tree_undefined_read", &[0x89, 0xf8, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let frame_offsets: BTreeMap<String, i64> = [("local_x".to_string(), -12)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    let hir = make_hir(
        "tree_undefined_read",
        vec![binding("param_1", int_ty(32, true))],
        vec![binding("local_x", int_ty(32, true))],
        int_ty(32, true),
        vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(local("local_x")),
                ty: int_ty(32, true),
            }),
            Default::default(),
        )],
    );
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &AdmissibleCase {
            args: &[7],
            initial_memory: &[],
        },
        &grounding,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "{:?}",
        report.outcome
    );
    assert_eq!(report.denominators.diverged_runs, 1);
    assert_denominators_consistent(&report);
}

/// The decompiler infers a 64-byte local where the machine's buffer is 128
/// bytes; the buffer escapes to a callee and the machine then stores at
/// `buf + 64`, one byte past the inferred extent, which the tree drops. An
/// extent only the decompiler vouches for cannot justify agreement.
#[test]
fn inferred_extent_too_small_with_callee_escape_is_never_equivalent() {
    // Same machine code as `frame_object_passed_to_callee_is_compared_in_full`.
    let code = [
        0x48, 0x81, 0xec, 0x88, 0x00, 0x00, 0x00, // sub rsp, 0x88
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+8]
        0xe8, 0x12, 0x00, 0x00, 0x00, // call +0x12 -> 0x23
        0xc7, 0x44, 0x24, 0x48, 0x2a, 0x00, 0x00, 0x00, // mov dword [rsp+0x48], 42
        0x31, 0xc0, // xor eax, eax
        0x48, 0x81, 0xc4, 0x88, 0x00, 0x00, 0x00, // add rsp, 0x88
        0xc3, // ret
        0xc3, // callee: ret
    ];
    let elf = build_x86_64_elf("inferred_too_small", &code);
    let call_site = TEST_CODE_VADDR + 0x0c;
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x88)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    let hir = make_hir(
        "inferred_too_small",
        Vec::new(),
        vec![binding("buf", aggregate_ty(64))],
        int_ty(32, true),
        vec![
            call_stmt(call_site, vec![local("buf")]),
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &RunPlan {
            runs: 4,
            ..RunPlan::default()
        },
        &grounding,
    );
    match &report.outcome {
        VerifyOutcome::Inconclusive { reason } => assert!(
            reason.contains("inferred extent"),
            "the reason must name the unjustified inferred extent: {reason}"
        ),
        other => panic!(
            "a callee escape bounded only by a too-small inferred extent must not pass: {other:?}"
        ),
    }
    assert_eq!(report.denominators.agreed_runs, 0);
    assert!(report.denominators.unknown_runs > 0);
    assert_eq!(report.denominators.unjustified_frame_runs, 0);
    assert!(report.unresolved_effects.iter().any(|effect| {
        effect.kind == UnresolvedEffectKind::MemoryAlias
            && effect
                .description
                .contains("escaped-frame memory is unknown")
    }));
    assert_denominators_consistent(&report);
}

/// A callee receives a pointer into an inferred stack object, but the run
/// cannot tell whether a machine-only byte is a missing decompiler store or
/// machine-private state. Keep the run unknown without mislabeling the
/// bounded escape as an unjustified frame exclusion.
#[test]
fn machine_only_byte_in_inferred_escaped_object_is_unknown_memory() {
    // Freestanding -O0 shape: one-byte local store, then a helper call that
    // receives another pointer into the same local object, then a one-byte
    // read back. The helper body is ret because ground-truth stubs calls.
    let code = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x30, // sub rsp, 0x30
        0xc6, 0x45, 0xe0, 0x00, // mov byte [rbp-0x20], 0
        0x48, 0x8d, 0x75, 0xd8, // lea rsi, [rbp-0x28]
        0x48, 0x83, 0xc6, 0x10, // add rsi, 0x10
        0x31, 0xff, // xor edi, edi
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, 8
        0xe8, 0x10, 0x00, 0x00, 0x00, // call helper at +0x30
        0x0f, 0xbe, 0x45, 0xe0, // movsx eax, byte [rbp-0x20]
        0x48, 0x83, 0xc4, 0x30, // add rsp, 0x30
        0x5d, 0xc3, // pop rbp; ret
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // pad to helper
        0xc3, // helper: ret
    ];
    let elf = build_x86_64_elf("inferred_escape_unknown_byte", &code);
    let call_site = TEST_CODE_VADDR + 0x1b;
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let frame_offsets: BTreeMap<String, i64> = [("buf".to_string(), -0x38)].into_iter().collect();
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, frame_offsets);
    let byte_ptr = |offset| HirExpr::PtrOffset {
        base: Box::new(local("buf")),
        offset,
    };
    let hir = make_hir(
        "inferred_escape_unknown_byte",
        Vec::new(),
        vec![binding("buf", aggregate_ty(40))],
        int_ty(32, true),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(byte_ptr(8)),
                    ty: int_ty(8, false),
                },
                rhs: HirExpr::Const(0, int_ty(8, false)),
            },
            call_stmt(
                call_site,
                vec![
                    HirExpr::Const(0, int_ty(32, true)),
                    byte_ptr(16),
                    HirExpr::Const(8, int_ty(32, false)),
                ],
            ),
            HirStmt::Return(
                Some(HirExpr::Cast {
                    ty: int_ty(32, true),
                    expr: Box::new(HirExpr::Load {
                        ptr: Box::new(byte_ptr(8)),
                        ty: int_ty(8, true),
                    }),
                }),
                Default::default(),
            ),
        ],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &RunPlan {
            runs: 4,
            ..RunPlan::default()
        },
        &grounding,
    );

    assert!(
        matches!(report.outcome, VerifyOutcome::Inconclusive { .. }),
        "unobserved escaped-object memory must never yield agreement: {report:?}"
    );
    assert!(report.denominators.unknown_runs > 0);
    assert_eq!(report.denominators.unjustified_frame_runs, 0);
    assert!(report.unresolved_effects.iter().any(|effect| {
        effect.kind == UnresolvedEffectKind::MemoryAlias
            && effect
                .description
                .contains("escaped-frame memory is unknown")
    }));
    assert_denominators_consistent(&report);
}

/// A store wider than the machine's into zero-initialized memory writes zeros
/// over zeros, which no byte comparison can see; the image's `.bss` is
/// therefore seeded in some synthetic runs. The faithful store stays
/// equivalent (the negative control); the over-wide one must diverge.
#[test]
fn an_over_wide_store_into_bss_is_not_hidden_by_its_zeros() {
    const BSS: u64 = 0x60_0000;
    // 89 3c 25 00 00 60 00    mov dword ptr [0x600000], edi
    // 89 f8                   mov eax, edi
    // c3                      ret
    let code = [0x89, 0x3c, 0x25, 0x00, 0x00, 0x60, 0x00, 0x89, 0xf8, 0xc3];
    let elf = build_x86_64_elf_with_bss("bss_store", &code, Some((BSS, 0x100)));
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let hir_storing = |name: &str, store_ty: NirType, rhs: HirExpr| {
        make_hir(
            name,
            vec![binding("param_1", int_ty(32, false))],
            Vec::new(),
            int_ty(32, false),
            vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Deref {
                        ptr: Box::new(HirExpr::Const(BSS as i64, ptr_ty())),
                        ty: store_ty,
                    },
                    rhs,
                },
                HirStmt::Return(
                    Some(HirExpr::Var("param_1".to_string())),
                    Default::default(),
                ),
            ],
        )
    };
    let plan = RunPlan {
        runs: 64,
        ..RunPlan::default()
    };

    let faithful = hir_storing(
        "bss_faithful",
        int_ty(32, false),
        HirExpr::Var("param_1".to_string()),
    );
    let ok = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&faithful),
        &faithful,
        &plan,
        &grounding,
    );
    assert_eq!(ok.outcome, VerifyOutcome::Equivalent { checked: 64 });
    assert!(
        ok.synthetic_agreements() > 0 && ok.native_admissible_agreements() > 0,
        "seeded runs are synthetic, the zero-start runs stay native-admissible: {:?}",
        ok.denominators
    );

    let wide = hir_storing(
        "bss_overwide",
        int_ty(64, false),
        HirExpr::Cast {
            ty: int_ty(64, false),
            expr: Box::new(HirExpr::Var("param_1".to_string())),
        },
    );
    let bad = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&wide),
        &wide,
        &plan,
        &grounding,
    );
    assert!(
        matches!(bad.outcome, VerifyOutcome::Diverged(_)),
        "a 64-bit store over a 32-bit one must diverge once .bss is not all zeros: {bad:?}"
    );
}

/// Run `code` (over a `.bss` at 0x600000) against a tree whose body is
/// `return <ret>;`, 64 synthetic runs.
fn bss_probe(tag: &str, code: &[u8], ret: HirExpr) -> fission_dir::GroundTruthReport {
    let elf = build_x86_64_elf_with_bss(tag, code, Some((0x60_0000, 0x100)));
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let hir = make_hir(
        tag,
        vec![binding("param_1", int_ty(32, false))],
        Vec::new(),
        int_ty(32, false),
        vec![HirStmt::Return(Some(ret), Default::default())],
    );
    check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &RunPlan {
            runs: 64,
            ..RunPlan::default()
        },
        &grounding,
    )
}

fn assert_seeded_divergence_is_synthetic(report: &fission_dir::GroundTruthReport) {
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "{:?}",
        report.outcome
    );
    assert!(
        report.native_admissible_divergences().is_empty(),
        "a divergence that exists only under seeded .bss is labelled native-admissible: {:?}",
        report.denominators
    );
    assert!(!report.synthetic_divergences().is_empty());
}

/// A vector read names its RAM operand directly, wider than eight bytes; the
/// emulator's memory observer used to drop it.
#[test]
fn a_wide_machine_read_of_seeded_bss_is_synthetic() {
    let zero = || HirExpr::Const(0, int_ty(32, false));
    // movdqu xmm0,[0x600000]; movq rax,xmm0; ret
    let sse_abs = [
        0xf3, 0x0f, 0x6f, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3,
    ];
    assert_seeded_divergence_is_synthetic(&bss_probe("wide_sse_abs", &sse_abs, zero()));
    // movdqu xmm0,[rip+0x1feff8] (= 0x600000); movq rax,xmm0; ret
    let sse_rip = [
        0xf3, 0x0f, 0x6f, 0x05, 0xf8, 0xef, 0x1f, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3,
    ];
    assert_seeded_divergence_is_synthetic(&bss_probe("wide_sse_rip", &sse_rip, zero()));
    // vmovdqu ymm0,[0x600000]; movq rax,xmm0; ret
    let avx = [
        0xc5, 0xfe, 0x6f, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3,
    ];
    assert_seeded_divergence_is_synthetic(&bss_probe("wide_avx_abs", &avx, zero()));
}

/// The same observer filter hid a machine write wider than eight bytes: the
/// machine zeroes 16 bytes of `.bss` and the tree writes nothing, which only
/// differs where the bytes were seeded.
#[test]
fn a_wide_machine_write_to_seeded_bss_is_seen() {
    // pxor xmm0,xmm0; movdqu [0x600000],xmm0; xor eax,eax; ret
    let code = [
        0x66, 0x0f, 0xef, 0xc0, 0xf3, 0x0f, 0x7f, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0x31, 0xc0,
        0xc3,
    ];
    let report = bss_probe("wide_write", &code, HirExpr::Const(0, int_ty(32, false)));
    assert_seeded_divergence_is_synthetic(&report);
}

/// Only the tree reads seeded `.bss` (the machine returns 0): the divergence
/// is again an artifact of the seeding.
#[test]
fn a_tree_only_read_of_seeded_bss_is_synthetic() {
    // xor eax,eax; ret
    let code = [0x31, 0xc0, 0xc3];
    let load = HirExpr::Load {
        ptr: Box::new(HirExpr::Const(0x60_0000, ptr_ty())),
        ty: int_ty(32, false),
    };
    assert_seeded_divergence_is_synthetic(&bss_probe("tree_only_read", &code, load));
}

/// The machine alone reads seeded `.bss` (the tree returns a constant): the
/// divergence exists only because the bytes were seeded, so it must be a
/// synthetic-model divergence, never a native-admissible one.
#[test]
fn a_machine_only_read_of_seeded_bss_is_synthetic() {
    const BSS: u64 = 0x60_0000;
    // 8b 04 25 00 00 60 00    mov eax, dword ptr [0x600000]
    // c3                      ret
    let code = [0x8b, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0xc3];
    let elf = build_x86_64_elf_with_bss("bss_read", &code, Some((BSS, 0x100)));
    let mut harness = EmulatorHarness::build(&elf.path, Some(50_000)).expect("harness");
    let grounding = leaf_grounding(&elf.path, TEST_CODE_VADDR, BTreeMap::new());
    let hir = make_hir(
        "bss_read_elided",
        vec![binding("param_1", int_ty(32, false))],
        Vec::new(),
        int_ty(32, false),
        vec![HirStmt::Return(
            Some(HirExpr::Const(0, int_ty(32, false))),
            Default::default(),
        )],
    );
    let report = check_ground_truth_report(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &RunPlan {
            runs: 64,
            ..RunPlan::default()
        },
        &grounding,
    );
    assert!(matches!(report.outcome, VerifyOutcome::Diverged(_)));
    assert!(
        report.native_admissible_divergences().is_empty(),
        "a divergence that exists only under seeded .bss is labelled native-admissible: {report:?}"
    );
    assert!(!report.synthetic_divergences().is_empty());
}

#[test]
fn erased_vector_signature_cannot_validate_as_a_bare_return() {
    // pxor xmm0, xmm1; ret. Neither tree declares the vector ABI.
    let elf = build_x86_64_elf("erased_vector", &[0x66, 0x0f, 0xef, 0xc1, 0xc3]);
    let binary = LoadedBinary::from_file(&elf.path).expect("load vector fixture");
    let flow = call_sites(&binary, TEST_CODE_VADDR).expect("decode vector fixture");
    assert_eq!(flow.fp_boundary_site, Some(TEST_CODE_VADDR));
    let hir = make_hir(
        "erased_vector",
        Vec::new(),
        Vec::new(),
        NirType::Unknown,
        vec![HirStmt::Return(None, Default::default())],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let report = check_admissible_case(
        &mut harness,
        TEST_CODE_VADDR,
        &to_prehir(&hir),
        &hir,
        &AdmissibleCase {
            args: &[],
            initial_memory: &[],
        },
        &Grounding {
            flow: Some(flow),
            ..Grounding::default()
        },
    );
    assert!(matches!(report.outcome, VerifyOutcome::Unsupported(_)));
    assert_eq!(report.denominators.checked_runs, 0);
    assert!(report.unresolved_effects.iter().any(|effect| {
        effect
            .description
            .contains("floating-point/vector state across the function boundary")
    }));
    assert_denominators_consistent(&report);

    let scalar = build_x86_64_elf("scalar_ret", &[0xc3]);
    let binary = LoadedBinary::from_file(&scalar.path).expect("load scalar fixture");
    let flow = call_sites(&binary, TEST_CODE_VADDR).expect("decode scalar fixture");
    assert_eq!(flow.fp_boundary_site, None);
}

#[test]
fn typed_machine_call_observes_scalar_fp_and_full_simd_return() {
    use fission_dir::TypedCallOutcome;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};

    // addsd xmm0,xmm1; ret
    let fp = build_x86_64_elf("typed_addsd", &[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    let mut harness = EmulatorHarness::build(&fp.path, Some(128)).expect("harness");
    let value = |ty, bits| AbiValue::new(ty, bits).unwrap();
    let args = [
        value(AbiType::F64, 2.0f64.to_bits().into()),
        value(AbiType::F64, 3.5f64.to_bits().into()),
    ];
    assert!(matches!(
        harness.call_typed(TEST_CODE_VADDR, &args, Some(AbiType::F64)).unwrap(),
        TypedCallOutcome::Returned(Some(v)) if v == value(AbiType::F64, 5.5f64.to_bits().into())
    ));

    // pxor xmm0,xmm1; ret. Both high and low halves must be observed.
    let simd = build_x86_64_elf("typed_pxor", &[0x66, 0x0f, 0xef, 0xc1, 0xc3]);
    let mut harness = EmulatorHarness::build(&simd.path, Some(128)).expect("harness");
    let lhs = 0x1234_5678_90ab_cdef_0123_4567_89ab_cdef;
    let rhs = 0xaaaa_bbbb_cccc_dddd_ffff_eeee_dddd_cccc;
    for rhs in [rhs, !rhs] {
        let args = [
            value(AbiType::Vector128, lhs),
            value(AbiType::Vector128, rhs),
        ];
        let expected = lhs ^ rhs;
        assert!(matches!(
            harness.call_typed(TEST_CODE_VADDR, &args, Some(AbiType::Vector128)).unwrap(),
            TypedCallOutcome::Returned(Some(v)) if v == value(AbiType::Vector128, expected)
        ));
    }
}

#[test]
fn typed_machine_call_places_the_ninth_float_on_the_stack() {
    use fission_dir::TypedCallOutcome;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};

    // movsd xmm0,[rsp+8]; ret. The ninth double crosses the register/stack boundary.
    let elf = build_x86_64_elf(
        "typed_fp_spill",
        &[0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08, 0xc3],
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let args: Vec<_> = (0..9)
        .map(|n| AbiValue::new(AbiType::F64, (n as f64).to_bits().into()).unwrap())
        .collect();
    assert!(matches!(
        harness.call_typed(TEST_CODE_VADDR, &args, Some(AbiType::F64)).unwrap(),
        TypedCallOutcome::Returned(Some(v)) if v == args[8]
    ));
}

#[test]
fn trusted_scalar_fp_prototype_compares_real_return_and_rejects_wrong_tree() {
    use fission_dir::typed_scalar::observe_typed_scalar_return;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};

    // addsd xmm0,xmm1; ret
    let elf = build_x86_64_elf("typed_fp_observation", &[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let ty = NirType::Float { bits: 64 };
    let mut hir = make_hir(
        "fp_add",
        vec![binding("a", ty.clone()), binding("b", ty.clone())],
        Vec::new(),
        ty.clone(),
        vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Var("b".into())),
                ty: ty.clone(),
            }),
            Default::default(),
        )],
    );
    let args = [
        AbiValue::new(AbiType::F64, 2.0f64.to_bits().into()).unwrap(),
        AbiValue::new(AbiType::F64, 3.5f64.to_bits().into()).unwrap(),
    ];
    let prehir = to_prehir(&hir);
    let observe = |harness: &mut EmulatorHarness, hir: &HirFunction| {
        observe_typed_scalar_return(harness, TEST_CODE_VADDR, &prehir, hir, &args, AbiType::F64)
    };
    assert!(observe(&mut harness, &hir).unwrap().return_agrees());
    let HirStmt::Return(Some(HirExpr::Binary { op, .. }), _) = &mut hir.body[0] else {
        unreachable!()
    };
    *op = HirBinaryOp::Sub;
    assert!(!observe(&mut harness, &hir).unwrap().return_agrees());
    // A missing FP argument must not be reconstructed from this wrong tree.
    hir.params.pop();
    assert!(observe(&mut harness, &hir).is_err());
}

#[test]
fn typed_call_rejects_unanswered_guest_operations_without_poisoning_later_calls() {
    use fission_dir::emu_driver::TypedCallOutcome;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};

    // mov dx,0x60; in al,dx; ret; ret (a separate clean function).
    let elf = build_x86_64_elf("typed_unanswered", &[0x66, 0xba, 0x60, 0, 0xec, 0xc3, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let arg = AbiValue::new(AbiType::F64, 1.25f64.to_bits().into()).unwrap();
    let error = harness
        .call_typed(TEST_CODE_VADDR, &[arg], Some(AbiType::F64))
        .unwrap_err();
    assert!(
        error.to_string().contains("unanswered guest operations"),
        "{error}"
    );
    assert!(matches!(
        harness.call_typed(TEST_CODE_VADDR + 6, &[arg], Some(AbiType::F64)).unwrap(),
        TypedCallOutcome::Returned(Some(value)) if value == arg
    ));
}

#[test]
fn sysv_wide_vector_call_observes_every_return_byte() {
    use fission_dir::TypedByteCallOutcome;
    use fission_emulator::arch::typed_abi::{AbiBytes, AbiType};

    // The emulator models VEX vmovdqa but no EVEX move yet, so the ZMM
    // callee returns its first argument untouched (a bare `ret`): zmm0 must
    // come back with all 64 distinct bytes, none dropped or zero-filled.
    for (name, ty, code, returns_second) in [
        (
            "ymm_abi",
            AbiType::Vector256,
            // vmovdqa ymm0,ymm1; ret
            &[0xc5, 0xfd, 0x6f, 0xc1, 0xc3][..],
            true,
        ),
        ("zmm_abi", AbiType::Vector512, &[0xc3][..], false),
    ] {
        let elf = build_x86_64_elf(name, code);
        let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
        let a = AbiBytes::new(
            ty,
            (0..ty.bytes())
                .map(|i| (i as u8).wrapping_mul(7) | 1)
                .collect(),
        )
        .unwrap();
        let b = AbiBytes::new(ty, (0..ty.bytes()).map(|i| (i as u8) ^ 0x9f).collect()).unwrap();
        let expected = if returns_second { b.clone() } else { a.clone() };
        assert!(matches!(
            harness.call_typed_bytes(TEST_CODE_VADDR, &[a, b], Some(ty)).unwrap(),
            TypedByteCallOutcome::Returned(Some(value)) if value == expected
        ));
    }
}

#[test]
fn typed_scalar_effects_detect_wrong_or_missing_fp_store_even_with_equal_return() {
    use fission_dir::typed_scalar::observe_typed_scalar_effects;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};
    let scratch = 0x50_0000;
    // movsd [rdi],xmm0; ret (xmm0 is also the return value).
    let elf = build_x86_64_elf_with_bss(
        "fp_memory_observation",
        &[0xf2, 0x0f, 0x11, 0x07, 0xc3],
        Some((scratch, 4096)),
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let fp = NirType::Float { bits: 64 };
    let hir = make_hir(
        "store_fp",
        vec![
            binding("p", NirType::Ptr(Box::new(fp.clone()))),
            binding("x", fp.clone()),
        ],
        vec![],
        fp.clone(),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: fp.clone(),
                },
                rhs: HirExpr::Var("x".into()),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
    );
    let prehir = to_prehir(&hir);
    let mut omitted = hir.clone();
    omitted.body.remove(0);
    for bits in [0, 0x3ff8_0000_0000_0000u128] {
        let args = [
            AbiValue::new(AbiType::I64, scratch.into()).unwrap(),
            AbiValue::new(AbiType::F64, bits).unwrap(),
        ];
        let range = scratch..scratch + 8;
        let ranges = std::slice::from_ref(&range);
        assert!(
            observe_typed_scalar_effects(
                &mut harness,
                TEST_CODE_VADDR,
                &prehir,
                &hir,
                &args,
                AbiType::F64,
                ranges
            )
            .unwrap()
            .observed_effects_agree()
        );
        assert!(
            !observe_typed_scalar_effects(
                &mut harness,
                TEST_CODE_VADDR,
                &prehir,
                &omitted,
                &args,
                AbiType::F64,
                ranges
            )
            .unwrap()
            .observed_effects_agree()
        );
        assert!(
            observe_typed_scalar_effects(
                &mut harness,
                TEST_CODE_VADDR,
                &to_prehir(&omitted),
                &omitted,
                &args,
                AbiType::F64,
                std::slice::from_ref(&(scratch + 8..scratch + 16))
            )
            .is_err()
        );
    }
}

#[test]
fn typed_scalar_effects_detect_missing_read_with_same_return_and_memory() {
    use fission_dir::typed_scalar::observe_typed_scalar_effects;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};
    let scratch = 0x50_0000;
    // movsd xmm0,[rdi]; ret; zero-filled memory agrees with x=0.
    let elf = build_x86_64_elf_with_bss(
        "fp_read_observation",
        &[0xf2, 0x0f, 0x10, 0x07, 0xc3],
        Some((scratch, 4096)),
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let fp = NirType::Float { bits: 64 };
    let hir = make_hir(
        "load_fp",
        vec![
            binding("p", NirType::Ptr(Box::new(fp.clone()))),
            binding("x", fp.clone()),
        ],
        vec![],
        fp.clone(),
        vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("p".into())),
                ty: fp,
            }),
            Default::default(),
        )],
    );
    let prehir = to_prehir(&hir);
    let mut omitted = hir.clone();
    omitted.body = vec![HirStmt::Return(
        Some(HirExpr::Var("x".into())),
        Default::default(),
    )];
    let args = [
        AbiValue::new(AbiType::I64, scratch.into()).unwrap(),
        AbiValue::new(AbiType::F64, 0).unwrap(),
    ];
    let range = scratch..scratch + 8;
    let ranges = std::slice::from_ref(&range);
    assert!(
        observe_typed_scalar_effects(
            &mut harness,
            TEST_CODE_VADDR,
            &prehir,
            &hir,
            &args,
            AbiType::F64,
            ranges
        )
        .unwrap()
        .observed_effects_agree()
    );
    assert!(
        !observe_typed_scalar_effects(
            &mut harness,
            TEST_CODE_VADDR,
            &to_prehir(&omitted),
            &omitted,
            &args,
            AbiType::F64,
            ranges
        )
        .unwrap()
        .observed_effects_agree()
    );
    assert!(
        observe_typed_scalar_effects(
            &mut harness,
            TEST_CODE_VADDR,
            &to_prehir(&omitted),
            &omitted,
            &args,
            AbiType::F64,
            std::slice::from_ref(&(scratch + 8..scratch + 16))
        )
        .is_err()
    );
}

#[test]
fn typed_vector_tree_observes_full_machine_return_and_detects_wrong_lanes() {
    use fission_dir::vector_tree::observe_integer_vector_return;
    use fission_dir::vector_value::VectorValue;
    use fission_midend_core::vector::{LaneType, VectorType};
    use fission_midend_prehir::ir::hir_stmts_to_prehir_stmts;

    // vpxor ymm0, ymm0, ymm1; ret
    let elf = build_x86_64_elf("typed_vector_tree", &[0xc5, 0xfd, 0xef, 0xc1, 0xc3]);
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let shape = VectorType::new(LaneType::I8, 32).unwrap();
    let ty = NirType::Vector(shape);
    let mut hir = make_hir(
        "xor_vector",
        vec![binding("a", ty.clone()), binding("b", ty.clone())],
        vec![],
        ty.clone(),
        vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Xor,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Var("b".into())),
                ty: ty.clone(),
            }),
            Default::default(),
        )],
    );
    hir.is_64bit = true;
    let pre = PreHirFunction {
        params: hir.params.iter().map(to_prehir_binding).collect(),
        body: hir_stmts_to_prehir_stmts(hir.body.clone()),
        return_type: ty,
        is_64bit: true,
        ..Default::default()
    };
    let args = [
        VectorValue::new(shape, (0..32u8).collect()).unwrap(),
        VectorValue::new(shape, (0..32u8).map(|i| i.wrapping_mul(7) | 0x80).collect()).unwrap(),
    ];
    let matched =
        observe_integer_vector_return(&mut harness, TEST_CODE_VADDR, &pre, &hir, &args, shape)
            .unwrap();
    assert!(matched.return_agrees(), "{matched:?}");

    if let HirStmt::Return(Some(HirExpr::Binary { op, .. }), _) = &mut hir.body[0] {
        *op = HirBinaryOp::Or;
    } else {
        unreachable!();
    }
    let wrong =
        observe_integer_vector_return(&mut harness, TEST_CODE_VADDR, &pre, &hir, &args, shape)
            .unwrap();
    assert!(!wrong.return_agrees(), "{wrong:?}");

    let wrong_shape = VectorType::new(LaneType::I16, 16).unwrap();
    assert!(
        observe_integer_vector_return(
            &mut harness,
            TEST_CODE_VADDR,
            &pre,
            &hir,
            &args,
            wrong_shape
        )
        .is_err()
    );
}

#[test]
fn vector_memory_observation_checks_full_bytes_and_same_value_accesses() {
    use fission_dir::vector_tree::{VectorTreeInput, observe_integer_vector_effects};
    use fission_dir::vector_value::VectorValue;
    use fission_midend_core::vector::{LaneType, VectorType};
    use fission_midend_prehir::ir::hir_stmts_to_prehir_stmts;

    let scratch = 0x50_0000;
    // vmovdqu [rdi], ymm0; vmovdqu ymm0,[rdi]; ret
    let elf = build_x86_64_elf_with_bss(
        "vector_memory_observation",
        &[0xc5, 0xfe, 0x7f, 0x07, 0xc5, 0xfe, 0x6f, 0x07, 0xc3],
        Some((scratch, 4096)),
    );
    let mut harness = EmulatorHarness::build(&elf.path, Some(128)).expect("harness");
    let shape = VectorType::new(LaneType::I8, 32).unwrap();
    let ty = NirType::Vector(shape);
    let mut hir = make_hir(
        "store_then_load_vector",
        vec![
            binding("p", NirType::Ptr(Box::new(ty.clone()))),
            binding("v", ty.clone()),
        ],
        vec![],
        ty.clone(),
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: ty.clone(),
                },
                rhs: HirExpr::Var("v".into()),
            },
            HirStmt::Return(
                Some(HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: ty.clone(),
                }),
                Default::default(),
            ),
        ],
    );
    hir.is_64bit = true;
    let pre = |hir: &HirFunction| PreHirFunction {
        params: hir.params.iter().map(to_prehir_binding).collect(),
        return_type: ty.clone(),
        body: hir_stmts_to_prehir_stmts(hir.body.clone()),
        is_64bit: true,
        ..Default::default()
    };
    let range = scratch..scratch + 32;
    let ranges = std::slice::from_ref(&range);
    let args = |bytes: Vec<u8>| {
        [
            VectorTreeInput::Pointer {
                address: scratch,
                pointee: shape,
            },
            VectorTreeInput::Vector(VectorValue::new(shape, bytes).unwrap()),
        ]
    };
    let observe = |harness: &mut EmulatorHarness,
                   hir: &HirFunction,
                   args: &[VectorTreeInput],
                   ranges: &[std::ops::Range<u64>]| {
        observe_integer_vector_effects(
            harness,
            TEST_CODE_VADDR,
            &pre(hir),
            hir,
            args,
            shape,
            ranges,
        )
    };
    let pattern = args((0..32u8).map(|i| i ^ 0xa5).collect());
    let full = observe(&mut harness, &hir, &pattern, ranges).unwrap();
    assert!(full.observed_effects_agree(), "{full:?}");
    let zero = args(vec![0; 32]);
    assert!(
        observe(&mut harness, &hir, &zero, ranges)
            .unwrap()
            .observed_effects_agree()
    );

    // Omitting a store of an already-zero value preserves return and memory,
    // but must be detected independently by the write footprint.
    let mut missing_write = hir.clone();
    missing_write.body.remove(0);
    assert!(
        !observe(&mut harness, &missing_write, &zero, ranges)
            .unwrap()
            .observed_effects_agree()
    );
    let mut missing_read = hir.clone();
    missing_read.body[1] = HirStmt::Return(Some(HirExpr::Var("v".into())), Default::default());
    assert!(
        !observe(&mut harness, &missing_read, &zero, ranges)
            .unwrap()
            .observed_effects_agree()
    );
    assert!(
        observe(
            &mut harness,
            &hir,
            &pattern,
            std::slice::from_ref(&(scratch..scratch + 31))
        )
        .is_err()
    );
}
