//! Microbenchmarks for `fission-cspec` XML parsing/resolution, DWARF and
//! pspec parsing, and register-model/entry-analysis helpers on synthetic
//! p-code functions.
//!
//! No external fixtures or compiled `.sla` resources are required.
//!
//! Run with: `cargo bench --profile quick-release -p fission-cspec --bench cspec_bench`

use fission_cspec::dwarf_regs::DwarfRegisterMappings;
use fission_cspec::pspec::PspecDocument;
use fission_cspec::{
    CallingConvention, CspecDocument, EntryFpEvidence, EntryRegisterParamUse, RegisterNamer,
    SlaRegisterMap, call_stack_alignment, infer_entry_fp_reads, infer_entry_register_param_arity,
    infer_entry_register_param_use, summarize_callee_stack_frame,
};
use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::space::{REGISTER_SPACE_ID, UNIQUE_SPACE_ID};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result. The
// only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged. `GlobalAlloc::alloc`'s caller
        // already guarantees the non-zero size that `System.alloc` requires.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which only
        // forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged: `ptr` came
        // from this allocator (that is, from `System`) with `layout`, and `GlobalAlloc::realloc`'s
        // caller guarantees `new_size` is non-zero and does not overflow when rounded up to
        // `layout`'s alignment.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }
    let total = total_start.elapsed();
    samples_ns.sort_unstable();
    let min_ns = samples_ns[0];
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_ns = samples_ns[(samples_ns.len() * 95) / 100];
    let mean_ns = total.as_nanos() / iters as u128;
    let ops_per_sec = (iters as f64) / total.as_secs_f64();
    println!(
        "{name:<36} iters={iters:<6} mean={mean_ns:>7}ns  p50={p50_ns:>7}ns  p95={p95_ns:>7}ns  min={min_ns:>7}ns  ({ops_per_sec:>10.1} ops/s)"
    );
}

fn measure_alloc(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(20) {
        f();
    }
    let mut calls = 0u128;
    let mut bytes = 0u128;
    let mut deallocs = 0u128;
    for _ in 0..iters {
        let c0 = ALLOC_CALLS.load(Ordering::Relaxed);
        let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
        let d0 = DEALLOC_CALLS.load(Ordering::Relaxed);
        f();
        black_box(());
        calls += ALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(c0) as u128;
        bytes += ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(b0) as u128;
        deallocs += DEALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(d0) as u128;
    }
    println!(
        "{name:<36} iters={iters:<6} allocs/op={:>8.2}  bytes/op={:>10.1}  deallocs/op={:>8.2}",
        calls as f64 / iters as f64,
        bytes as f64 / iters as f64,
        deallocs as f64 / iters as f64
    );
}

fn synthetic_cspec_xml() -> String {
    synthetic_cspec_xml_scaled(12, 6)
}

fn synthetic_cspec_xml_scaled(prototypes: usize, fixups: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <stackpointer register="RSP" space="ram"/>
  <default_proto>
    <prototype name="__stdcall" extrapop="8" stackshift="8">
      <input>
        <pentry minsize="4" maxsize="8" metatype="float"><register name="XMM0_Qa"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="RDI"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="RSI"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="RDX"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="RCX"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="R8"/></pentry>
        <pentry minsize="1" maxsize="8"><register name="R9"/></pentry>
        <pentry minsize="1" maxsize="500" align="8"><addr offset="8" space="stack"/></pentry>
      </input>
      <output>
        <pentry minsize="1" maxsize="8"><register name="RAX"/></pentry>
      </output>
      <unaffected>
        <register name="RBX"/><register name="RSP"/><register name="RBP"/>
        <register name="R12"/><register name="R13"/><register name="R14"/><register name="R15"/>
      </unaffected>
      <killedbycall>
        <register name="RAX"/><register name="RCX"/><register name="RDX"/>
      </killedbycall>
    </prototype>
  </default_proto>
"#,
    );
    for i in 0..prototypes {
        xml.push_str(&format!(
            "  <prototype name=\"proto_{i}\" extrapop=\"8\"><input><pentry><register name=\"RDI\"/></pentry><pentry><register name=\"RSI\"/></pentry></input><output><pentry><register name=\"RAX\"/></pentry></output><unaffected><register name=\"RBX\"/></unaffected></prototype>\n"
        ));
    }
    for i in 0..fixups {
        xml.push_str(&format!(
            "  <callfixup name=\"fixup_{i}\">\n    <target name=\"__helper_{i}\"/>\n    <target name=\"__helper_{i}_alt\"/>\n    <pcode><body><![CDATA[r0 = r0 + 4; if (r1 > 0) goto done;]]></body></pcode>\n  </callfixup>\n"
        ));
    }
    xml.push_str("</compiler_spec>");
    xml
}

fn synthetic_reg_map() -> SlaRegisterMap {
    let mut m = SlaRegisterMap::default();
    for (name, off) in [
        ("RAX", 0x00u64),
        ("RCX", 0x08),
        ("RDX", 0x10),
        ("RBX", 0x18),
        ("RSP", 0x20),
        ("RBP", 0x28),
        ("RSI", 0x30),
        ("RDI", 0x38),
        ("R8", 0x80),
        ("R9", 0x88),
        ("R10", 0x90),
        ("R11", 0x98),
        ("R12", 0xa0),
        ("R13", 0xa8),
        ("R14", 0xb0),
        ("R15", 0xb8),
        ("XMM0_QA", 0x4000),
    ] {
        m.insert(name.to_string(), (off, 8));
    }
    m
}

fn synthetic_dwarf_xml() -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<dwarf>\n<!-- <register_mapping dwarf=\"99\" ghidra=\"IGNORED\"/> -->\n<register_mappings>\n",
    );
    for (dwarf, name) in [
        (0, "RAX"),
        (1, "RDX"),
        (2, "RCX"),
        (3, "RBX"),
        (4, "RSI"),
        (5, "RDI"),
        (6, "RBP"),
        (7, "RSP"),
    ] {
        xml.push_str(&format!(
            "  <register_mapping dwarf=\"{dwarf}\" ghidra=\"{name}\"/>\n"
        ));
    }
    xml.push_str("  <register_mapping dwarf=\"8\" ghidra=\"R8\" auto_count=\"8\"/>\n");
    xml.push_str("</register_mappings>\n</dwarf>");
    xml
}

fn synthetic_dwarf_xml_n(extra_mappings: usize) -> String {
    let mut xml = synthetic_dwarf_xml();
    let insert_at = xml.rfind("</register_mappings>").unwrap_or(xml.len());
    let mut extra = String::new();
    for i in 0..extra_mappings {
        extra.push_str(&format!(
            "  <register_mapping dwarf=\"{}\" ghidra=\"REG_{i}\"/>\n",
            100 + i
        ));
    }
    xml.insert_str(insert_at, &extra);
    xml
}

fn synthetic_pspec_xml() -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<processor_spec>\n<programcounter register=\"RIP\"/>\n<context_data>\n<context_set>\n<set name=\"addrsize\" val=\"8\"/>\n<set name=\"opsize\" val=\"0x40\"/>\n</context_set>\n<tracked_set>\n<set name=\"DF\" val=\"0\"/>\n<set name=\"spsr\" val=\"0\"/>\n</tracked_set>\n</context_data>\n<volatile outputop=\"ignore\">\n",
    );
    for i in 0..8 {
        xml.push_str(&format!(
            "  <range space=\"ram\" first=\"0x{:x}\" last=\"0x{:x}\"/>\n",
            0xfee0_0000u64 + i * 0x100,
            0xfee0_0000u64 + i * 0x100 + 0xff,
        ));
    }
    xml.push_str("</volatile>\n<register_data>\n");
    for i in 0..32 {
        xml.push_str(&format!(
            "  <register name=\"hidden_{i}\" group=\"FLAGS\" hidden=\"true\"/>\n"
        ));
    }
    for i in 0..8 {
        xml.push_str(&format!(
            "  <register name=\"XMM{i}\" group=\"AVX\" vector_lane_sizes=\"4,8,16\"/>\n"
        ));
    }
    xml.push_str("</register_data>\n</processor_spec>");
    xml
}

fn synthetic_pspec_xml_n(total_registers: usize) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<processor_spec>\n<programcounter register=\"RIP\"/>\n<context_data>\n<context_set>\n<set name=\"addrsize\" val=\"8\"/>\n<set name=\"opsize\" val=\"0x40\"/>\n</context_set>\n<tracked_set>\n<set name=\"DF\" val=\"0\"/>\n<set name=\"spsr\" val=\"0\"/>\n</tracked_set>\n</context_data>\n<volatile outputop=\"ignore\">\n",
    );
    for i in 0..8 {
        xml.push_str(&format!(
            "  <range space=\"ram\" first=\"0x{:x}\" last=\"0x{:x}\"/>\n",
            0xfee0_0000u64 + i * 0x100,
            0xfee0_0000u64 + i * 0x100 + 0xff,
        ));
    }
    xml.push_str("</volatile>\n<register_data>\n");
    let hidden = total_registers.saturating_mul(2) / 3;
    let vector = total_registers.saturating_sub(hidden);
    for i in 0..hidden {
        xml.push_str(&format!(
            "  <register name=\"hidden_{i}\" group=\"FLAGS\" hidden=\"true\"/>\n"
        ));
    }
    for i in 0..vector {
        xml.push_str(&format!(
            "  <register name=\"XMM{i}\" group=\"AVX\" vector_lane_sizes=\"4,8,16\"/>\n"
        ));
    }
    xml.push_str("</register_data>\n</processor_spec>");
    xml
}

/// Build a `RegisterNamer` without touching any on-disk cspec/SLA resource:
/// `CallingConvention::Generic` with no language id makes `from_options` skip
/// resource lookup, then the public ABI/offset fields are set directly.
fn synthetic_namer(
    abi: CallingConvention,
    format: &str,
    pointer_size: u32,
    int_offsets: Vec<u64>,
    float_offsets: Vec<u64>,
    stack_pointer_offset: Option<u64>,
) -> RegisterNamer {
    let options = fission_cspec::NirRenderOptions {
        calling_convention: CallingConvention::Generic,
        language_id: None,
        format: format.to_string(),
        is_64bit: pointer_size == 8,
        pointer_size,
        cspec_param_offsets: Some(int_offsets),
        cspec_float_param_offsets: if float_offsets.is_empty() {
            None
        } else {
            Some(float_offsets)
        },
        cspec_stack_pointer_offset: stack_pointer_offset,
        ..Default::default()
    };
    let mut namer = RegisterNamer::from_options(&options);
    namer.abi = abi;
    namer
}

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(seq_num: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address: 0x1000 + u64::from(seq_num) * 4,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn synthetic_fp_function() -> PcodeFunction {
    let a = 0x100u64;
    let b = 0x120u64;
    let tmp = 0x10000u64;
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                op(
                    0,
                    PcodeOpcode::FloatAdd,
                    Some(reg(a, 8)),
                    vec![reg(a, 8), reg(b, 8)],
                ),
                op(
                    1,
                    PcodeOpcode::FloatMult,
                    Some(reg(tmp, 8)),
                    vec![reg(b, 8), reg(a, 8)],
                ),
                op(
                    2,
                    PcodeOpcode::FloatNeg,
                    Some(reg(tmp + 16, 8)),
                    vec![reg(tmp, 8)],
                ),
                op(3, PcodeOpcode::Return, None, vec![]),
            ],
        }],
    }
}

fn synthetic_fp_function_n(count: usize) -> PcodeFunction {
    let a = 0x100u64;
    let b = 0x120u64;
    let mut ops = Vec::with_capacity(count + 1);
    for i in 0..count {
        let tmp = 0x10000 + (i as u64 % 128) * 8;
        let opcode = if i % 2 == 0 {
            PcodeOpcode::FloatAdd
        } else {
            PcodeOpcode::FloatMult
        };
        ops.push(op(
            i as u32,
            opcode,
            Some(uniq(tmp, 8)),
            vec![reg(a, 8), reg(b, 8)],
        ));
    }
    ops.push(op(count as u32, PcodeOpcode::Return, None, vec![]));
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    }
}

fn synthetic_arity_function() -> PcodeFunction {
    let rdi = 0x38u64;
    let rsi = 0x30u64;
    let rdx = 0x10u64;
    let rax = 0x00u64;
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                op(0, PcodeOpcode::Copy, Some(reg(rax, 4)), vec![reg(rdi, 4)]),
                op(
                    1,
                    PcodeOpcode::IntAdd,
                    Some(reg(rax, 4)),
                    vec![reg(rax, 4), reg(rsi, 4)],
                ),
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(reg(rax, 4)),
                    vec![reg(rax, 4), reg(rdx, 4)],
                ),
                op(3, PcodeOpcode::Return, None, vec![reg(rax, 4)]),
            ],
        }],
    }
}

fn synthetic_x86_32_stack_function() -> PcodeFunction {
    const ESP: u64 = 0x10;
    const EAX: u64 = 0x00;
    const ECX: u64 = 0x04;
    const EIP: u64 = 0x1c;

    let mut ops = Vec::new();
    let mut seq = 0u32;
    let mut push = |ops: &mut Vec<PcodeOp>, opcode: PcodeOpcode, out, inputs| {
        ops.push(op(seq, opcode, out, inputs));
        seq += 1;
    };
    // mov eax, [esp+4]
    push(
        &mut ops,
        PcodeOpcode::IntAdd,
        Some(uniq(0x200, 4)),
        vec![reg(ESP, 4), Varnode::constant(4, 4)],
    );
    push(
        &mut ops,
        PcodeOpcode::Load,
        Some(reg(EAX, 4)),
        vec![Varnode::constant(3, 4), uniq(0x200, 4)],
    );
    // mov ecx, [esp+8]
    push(
        &mut ops,
        PcodeOpcode::IntAdd,
        Some(uniq(0x200, 4)),
        vec![reg(ESP, 4), Varnode::constant(8, 4)],
    );
    push(
        &mut ops,
        PcodeOpcode::Load,
        Some(reg(ECX, 4)),
        vec![Varnode::constant(3, 4), uniq(0x200, 4)],
    );
    // ret: load return address, esp += 4, return
    push(
        &mut ops,
        PcodeOpcode::Load,
        Some(reg(EIP, 4)),
        vec![Varnode::constant(3, 4), reg(ESP, 4)],
    );
    push(
        &mut ops,
        PcodeOpcode::IntAdd,
        Some(reg(ESP, 4)),
        vec![reg(ESP, 4), Varnode::constant(4, 4)],
    );
    push(&mut ops, PcodeOpcode::Return, None, vec![reg(EIP, 4)]);

    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    }
}

fn main() {
    let cspec_xml = synthetic_cspec_xml();
    let doc = CspecDocument::parse_str(&cspec_xml).unwrap();
    let reg_map = synthetic_reg_map();

    measure("cspec_parse_xml_full", 10_000, || {
        let parsed = CspecDocument::parse_str(black_box(&cspec_xml)).unwrap();
        black_box(parsed.prototypes.len());
    });

    measure("cspec_resolve_default_proto", 50_000, || {
        let resolved = doc.resolve(black_box(&reg_map));
        black_box(
            resolved
                .default_proto
                .as_ref()
                .map(|p| p.int_param_offsets.len()),
        );
    });

    measure("cspec_callfixup_targets", 200_000, || {
        let targets = doc.callfixup_targets(black_box("fixup_3"));
        black_box(targets.len());
    });

    let dwarf_xml = synthetic_dwarf_xml();
    let mappings = DwarfRegisterMappings::parse_str(&dwarf_xml);
    measure("dwarf_parse_xml_autocount", 50_000, || {
        let parsed = DwarfRegisterMappings::parse_str(black_box(&dwarf_xml));
        black_box(parsed.by_dwarf_num.len());
    });
    measure("dwarf_lookup_register", 5_000_000, || {
        black_box(mappings.ghidra_name_for(black_box(12)));
    });

    let pspec_xml = synthetic_pspec_xml();
    let pspec = PspecDocument::parse_str(&pspec_xml);
    measure("pspec_parse_xml_full", 10_000, || {
        let parsed = PspecDocument::parse_str(black_box(&pspec_xml));
        black_box(parsed.hidden_registers.len());
    });
    measure("pspec_lookup_hidden", 5_000_000, || {
        black_box(pspec.hidden_registers.contains(black_box("hidden_17")));
    });

    let fp_namer = synthetic_namer(
        CallingConvention::SystemVAmd64,
        "ELF64",
        8,
        vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
        vec![0x100, 0x120],
        Some(0x20),
    );
    let fp_function = synthetic_fp_function();
    let fp_evidence: EntryFpEvidence = infer_entry_fp_reads(&fp_function, &fp_namer, false);
    assert!(
        !fp_evidence.reads.is_empty(),
        "synthetic fp function should yield reads"
    );
    measure("entry_fp_infer_reads", 200_000, || {
        let evidence = infer_entry_fp_reads(black_box(&fp_function), black_box(&fp_namer), false);
        black_box(evidence.reads.len());
    });

    let arity_function = synthetic_arity_function();
    let arity = infer_entry_register_param_arity(&arity_function, &fp_namer);
    assert_eq!(
        arity,
        Some(3),
        "synthetic arity fixture reads three registers"
    );
    measure("entry_register_param_arity", 200_000, || {
        let arity =
            infer_entry_register_param_arity(black_box(&arity_function), black_box(&fp_namer));
        black_box(arity);
    });
    measure("entry_register_param_use", 100_000, || {
        let use_info: EntryRegisterParamUse = infer_entry_register_param_use(
            black_box(&arity_function),
            black_box(&fp_namer),
            &|_| false,
            Some(8),
        );
        black_box(use_info.read_arity);
    });

    let stack_namer = synthetic_namer(
        CallingConvention::X86_32,
        "ELF",
        4,
        vec![],
        vec![],
        Some(0x10),
    );
    let stack_function = synthetic_x86_32_stack_function();
    let frame = summarize_callee_stack_frame(&stack_function, &stack_namer, Some(4));
    assert_eq!(frame.return_stack_delta, Some(4));
    assert_eq!(frame.incoming_stack_extent, Some(12));
    measure("callee_stack_frame_summary", 200_000, || {
        let frame = summarize_callee_stack_frame(
            black_box(&stack_function),
            black_box(&stack_namer),
            Some(4),
        );
        black_box((frame.return_stack_delta, frame.incoming_stack_extent));
    });

    measure("namer_hw_name_offsets", 500_000, || {
        let name = fp_namer.hw_name(black_box(&reg(0x38, 4)));
        black_box(name);
    });

    measure("call_stack_alignment_lookup", 2_000_000, || {
        black_box(call_stack_alignment(black_box(CallingConvention::X86_32)));
    });

    for prototypes in [4usize, 16, 64] {
        let scaled_xml = synthetic_cspec_xml_scaled(prototypes, prototypes / 2);
        let iters = match prototypes {
            4 => 1_500,
            16 => 400,
            _ => 100,
        };
        let name = format!("scaling_cspec_parse_nprotos{prototypes}");
        measure(&name, iters, || {
            let parsed = CspecDocument::parse_str(black_box(&scaled_xml)).unwrap();
            black_box(parsed.prototypes.len());
        });
    }

    for extra in [8usize, 64, 256] {
        let scaled_xml = synthetic_dwarf_xml_n(extra);
        let iters = match extra {
            8 => 3_000,
            64 => 500,
            _ => 120,
        };
        let name = format!("scaling_dwarf_parse_nmappings{extra}");
        measure(&name, iters, || {
            let parsed = DwarfRegisterMappings::parse_str(black_box(&scaled_xml));
            black_box(parsed.by_dwarf_num.len());
        });
    }

    for total in [16usize, 64, 256] {
        let scaled_xml = synthetic_pspec_xml_n(total);
        let iters = match total {
            16 => 1_500,
            64 => 400,
            _ => 100,
        };
        let name = format!("scaling_pspec_parse_nregs{total}");
        measure(&name, iters, || {
            let parsed = PspecDocument::parse_str(black_box(&scaled_xml));
            black_box(parsed.hidden_registers.len());
        });
    }

    for count in [8usize, 32, 128] {
        let scaled_fp = synthetic_fp_function_n(count);
        let iters = match count {
            8 => 20_000,
            32 => 5_000,
            _ => 1_500,
        };
        let name = format!("scaling_entry_fp_ops{count}");
        measure(&name, iters, || {
            let evidence = infer_entry_fp_reads(black_box(&scaled_fp), black_box(&fp_namer), false);
            black_box(evidence.reads.len());
        });
    }

    measure_alloc("alloc_cspec_parse_xml_full", 1_000, || {
        let parsed = CspecDocument::parse_str(black_box(&cspec_xml)).unwrap();
        black_box(parsed.prototypes.len());
    });
    measure_alloc("alloc_dwarf_parse_xml", 2_000, || {
        let parsed = DwarfRegisterMappings::parse_str(black_box(&dwarf_xml));
        black_box(parsed.by_dwarf_num.len());
    });
    measure_alloc("alloc_pspec_parse_xml_full", 1_000, || {
        let parsed = PspecDocument::parse_str(black_box(&pspec_xml));
        black_box(parsed.hidden_registers.len());
    });
    measure_alloc("alloc_entry_fp_infer_reads", 5_000, || {
        let evidence = infer_entry_fp_reads(black_box(&fp_function), black_box(&fp_namer), false);
        black_box(evidence.reads.len());
    });
}
