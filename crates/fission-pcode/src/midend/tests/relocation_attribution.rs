//! Which memory access a code relocation may name.
//!
//! A relocation patches bytes of one instruction and describes one link-time
//! operand. Object files, `ld -r` output and `--emit-relocs` images keep them,
//! so the builder must not lend one to another instruction's access or to an
//! access whose address is only known at run time.

use super::*;
use fission_loader::loader::types::{RelocationOperand, RelocationOperandKind};
use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, UNIQUE_SPACE_ID};

const BASE: u64 = 0x100000;

/// x86-64 register offsets.
const RAX: u64 = 0x0;
const RCX: u64 = 0x8;
const RDX: u64 = 0x10;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;
const FS_OFFSET: u64 = 0x110;
const GS_OFFSET: u64 = 0x118;

/// AArch64 register offsets.
const X0: u64 = 0x4000;
const X1: u64 = 0x4008;

fn at(
    seq_num: u32,
    address: u64,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn one_block(ops: Vec<PcodeOp>) -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    }
}

fn sysv_options() -> MlilPreviewOptions {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.sla_register_map = Some(
        [
            ((FS_OFFSET, 8), "FS_OFFSET".to_string()),
            ((GS_OFFSET, 8), "GS_OFFSET".to_string()),
        ]
        .into_iter()
        .collect(),
    );
    options
}

fn relocate(options: &mut MlilPreviewOptions, site: u64, name: &str) {
    options.relocation_names.insert(site, name.to_string());
}

fn global(options: &mut MlilPreviewOptions, address: u64, name: &str, size: u64) {
    options.global_names.insert(address, name.to_string());
    options.global_sizes.insert(address, size);
}

fn render(ops: Vec<PcodeOp>, options: &MlilPreviewOptions) -> String {
    render_mlil_preview(&one_block(ops), "probe", BASE, options)
        .expect("preview render should succeed")
}

/// `*p = v; sink();` -- `movups %xmm0,(%rdx)` is 3 bytes, so the call's
/// relocation sits 4 bytes past the store's address.
#[test]
fn a_store_does_not_take_the_next_instructions_relocation() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 4, "sink");
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), reg(RDI, 8), reg(RSI, 8)],
            ),
            at(1, BASE + 3, PcodeOpcode::Call, None, vec![cst(0x101000, 8)]),
            at(2, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    // The printer calls a parameter it sees stored or loaded through `ptr`.
    assert!(rendered.contains("*ptr = param_2;"), "{rendered}");
    assert!(!rendered.contains("sink = "), "{rendered}");
}

/// The same for a load: `return *p;` followed by an instruction that is
/// relocated 4 bytes past the load's address.
#[test]
fn a_load_does_not_take_the_next_instructions_relocation() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 4, "sink");
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 8)),
                vec![cst(3, 8), reg(RDI, 8)],
            ),
            at(1, BASE + 3, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("return *ptr;"), "{rendered}");
    assert!(!rendered.contains("sink"), "{rendered}");
}

/// Fixed-width ISAs: the next instruction is exactly 4 bytes on, so every
/// store right before `bl sym` was named `sym`.
#[test]
fn a_fixed_width_store_does_not_take_the_following_calls_relocation() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    relocate(&mut options, BASE + 4, "sink");
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), reg(X0, 8), reg(X1, 8)],
            ),
            at(1, BASE + 4, PcodeOpcode::Call, None, vec![cst(0x101000, 8)]),
            at(2, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("*ptr = param_2;"), "{rendered}");
    assert!(!rendered.contains("sink = "), "{rendered}");
}

/// `tbl[i]`: the relocation is the displacement of an access whose address
/// also depends on a register. Naming the access `tbl` drops the index.
#[test]
fn an_indexed_access_keeps_its_index() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 3, "tbl");
    global(&mut options, 0x200000, "tbl", 64);
    let scaled = uniq(0x100, 8);
    let ptr = uniq(0x108, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntMult,
                Some(scaled.clone()),
                vec![reg(RDI, 8), cst(8, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::IntAdd,
                Some(ptr.clone()),
                vec![scaled, cst(0x200000, 8)],
            ),
            at(
                2,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 8)),
                vec![cst(3, 8), ptr],
            ),
            at(3, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("param_1"), "{rendered}");
    assert!(!rendered.contains("return &tbl;"), "{rendered}");
}

/// `*p = &counter;`: the relocation is the stored immediate, not the
/// destination.
#[test]
fn a_relocated_immediate_does_not_rename_the_destination() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 3, "counter");
    global(&mut options, 0x200008, "counter", 4);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), reg(RDI, 8), cst(0x200008, 8)],
            ),
            at(1, BASE + 7, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("*ptr = "), "{rendered}");
    assert!(!rendered.contains("counter = "), "{rendered}");
}

/// `p->f == callee` (`cmpq $callee, 8(%rdi)`): folding the load into
/// `&callee` deleted the memory read and one side of the branch.
#[test]
fn a_compare_with_a_relocated_immediate_still_reads_memory() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 4, "callee");
    global(&mut options, 0x200000, "callee", 16);
    let field = uniq(0x100, 8);
    let loaded = uniq(0x108, 8);
    let equal = uniq(0x110, 1);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntAdd,
                Some(field.clone()),
                vec![reg(RDI, 8), cst(8, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![cst(3, 8), field],
            ),
            at(
                2,
                BASE,
                PcodeOpcode::IntEqual,
                Some(equal.clone()),
                vec![loaded, cst(0x200000, 8)],
            ),
            at(
                3,
                BASE,
                PcodeOpcode::IntZExt,
                Some(reg(RAX, 8)),
                vec![equal],
            ),
            at(4, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    let body = rendered.split_once('{').map_or("", |(_, body)| body);
    assert!(body.contains("param_1"), "{rendered}");
    assert!(body.contains("&callee"), "{rendered}");
}

/// A per-CPU store is a link-time offset from the segment base: `mov
/// %rdi,%gs:pcpu` is named. Its relocation is 5 bytes into the instruction,
/// past the old 4-byte window.
#[test]
fn a_segment_relative_store_is_named_by_its_own_relocation() {
    for base in [FS_OFFSET, GS_OFFSET] {
        for field in [4, 5] {
            let mut options = sysv_options();
            relocate(&mut options, BASE + field, "pcpu");
            global(&mut options, 0x200000, "pcpu", 8);
            let ptr = uniq(0x100, 8);
            let rendered = render(
                vec![
                    at(
                        0,
                        BASE,
                        PcodeOpcode::IntAdd,
                        Some(ptr.clone()),
                        vec![reg(base, 8), cst(0x40, 8)],
                    ),
                    at(
                        1,
                        BASE,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(3, 8), ptr, reg(RDI, 8)],
                    ),
                    at(2, BASE + 9, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
                &options,
            );
            assert!(
                rendered.contains("pcpu = param_1;"),
                "base {base:#x}, field +{field}:\n{rendered}"
            );
        }
    }
}

/// A TLS symbol is not a global symbol, so a store given its name would be a
/// write to a local nobody reads, and presentation would delete it. It stays a
/// store through the thread pointer.
#[test]
fn a_thread_local_store_is_not_dropped() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 5, "tls_var");
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![reg(FS_OFFSET, 8), cst(-4, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), pointer, reg(RDI, 8)],
            ),
            at(2, BASE + 9, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("fs_offset"), "{rendered}");
    assert!(rendered.contains("= param_1;"), "{rendered}");
    assert!(!rendered.contains("tls_var"), "{rendered}");
}

/// Control: a load from a slot that holds a symbol's address (a GOT entry)
/// still yields that address.
#[test]
fn a_slot_load_still_yields_the_symbols_address() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    relocate(&mut options, BASE + 4, "ext_g");
    global(&mut options, 0x200000, "ext_g", 4);
    let page = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(page.clone()),
                vec![cst(0x300000, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Load,
                Some(reg(X0, 8)),
                vec![cst(3, 8), page],
            ),
            at(2, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("return &ext_g;"), "{rendered}");
}

/// `load(address)` with the instruction's relocation naming `name`, as an
/// AArch64 `adrp; ldr` pair does.
fn relocated_load(options: &mut MlilPreviewOptions, address: i64, name: &str) -> String {
    relocate(options, BASE + 4, name);
    let pointer = uniq(0x100, 8);
    render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(pointer.clone()),
                vec![cst(address, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Load,
                Some(reg(X0, 8)),
                vec![cst(3, 8), pointer],
            ),
            at(2, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        options,
    )
}

/// A direct access reads the symbol itself: `return ext_g;`, not
/// `return &ext_g;`.
#[test]
fn a_direct_load_yields_the_symbols_value() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    global(&mut options, 0x200000, "ext_g", 8);
    let rendered = relocated_load(&mut options, 0x200000, "ext_g");
    assert!(rendered.contains("return ext_g;"), "{rendered}");
}

/// An access past the symbol's start keeps its offset. An undefined symbol
/// has no size, and its addend may reach past it.
#[test]
fn a_direct_load_keeps_the_offset_into_the_symbol() {
    for (start, size) in [(0x200000, Some(32)), (0x900000, None)] {
        let mut options = preview_options_for(CallingConvention::AArch64);
        options.global_names.insert(start, "ext_s".to_string());
        if let Some(size) = size {
            options.global_sizes.insert(start, size);
        }
        let rendered = relocated_load(&mut options, start as i64 + 16, "ext_s");
        assert!(
            rendered.contains("return *(unsigned long long *)((uint8_t *)(&ext_s) + 16);"),
            "size {size:?}:\n{rendered}"
        );
    }
}

/// RISC-V adds its `%lo` field as a temporary holding the constant.
#[test]
fn a_direct_load_through_a_computed_constant_yields_the_value() {
    let mut options = preview_options_for(CallingConvention::RiscV64);
    relocate(&mut options, BASE + 4, "ext_g");
    global(&mut options, 0x200010, "ext_g", 8);
    let a0 = reg(0x2050, 8);
    let a5 = reg(0x2078, 8);
    let low = uniq(0x100, 8);
    let pointer = uniq(0x108, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(a5.clone()),
                vec![cst(0x200000, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Copy,
                Some(low.clone()),
                vec![cst(0x10, 8)],
            ),
            at(
                2,
                BASE + 4,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![a5, low],
            ),
            at(
                3,
                BASE + 4,
                PcodeOpcode::Load,
                Some(a0),
                vec![cst(3, 8), pointer],
            ),
            at(4, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("return ext_g;"), "{rendered}");
}

/// `mov %gs:pcpu,%rax` reads this CPU's value, not its address.
#[test]
fn a_segment_relative_load_yields_the_value() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 5, "pcpu");
    global(&mut options, 0x200000, "pcpu", 8);
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![reg(GS_OFFSET, 8), cst(0x40, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 8)),
                vec![cst(3, 8), pointer],
            ),
            at(2, BASE + 9, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("return pcpu;"), "{rendered}");
}

/// `gp->x = v`: the loaded pointer is `gp`'s value, so the store goes through
/// it and does not overwrite `gp`.
#[test]
fn a_store_through_a_loaded_global_pointer_goes_through_it() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    relocate(&mut options, BASE + 4, "gp");
    global(&mut options, 0x200000, "gp", 8);
    let pointer = uniq(0x100, 8);
    let loaded = reg(0x4040, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(pointer.clone()),
                vec![cst(0x200000, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![cst(3, 8), pointer],
            ),
            at(
                2,
                BASE + 8,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), loaded, reg(X0, 8)],
            ),
            at(3, BASE + 12, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(
        rendered.contains("*(unsigned long long *)(gp) = param_1;"),
        "{rendered}"
    );
}

/// A GOT or import slot is named after its symbol, but it holds the symbol's
/// address: loading it yields `&ext_g`.
#[test]
fn a_load_from_an_import_slot_yields_the_symbols_address() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    relocate(&mut options, BASE + 4, "ext_g");
    global(&mut options, 0x200000, "ext_g", 8);
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "slot.elf".to_string(),
        fission_loader::loader::DataBuffer::Heap(vec![]),
    )
    .format("ELF64")
    .is_64bit(true)
    .add_iat_symbol(0x200000, "ext_g".to_string())
    .build()
    .expect("binary");
    let pointer = uniq(0x100, 8);
    let ops = vec![
        at(
            0,
            BASE,
            PcodeOpcode::Copy,
            Some(pointer.clone()),
            vec![cst(0x200000, 8)],
        ),
        at(
            1,
            BASE + 4,
            PcodeOpcode::Load,
            Some(reg(X0, 8)),
            vec![cst(3, 8), pointer],
        ),
        at(2, BASE + 8, PcodeOpcode::Return, None, vec![cst(0, 8)]),
    ];
    let rendered = render_mlil_preview_with_binary_and_context(
        &one_block(ops),
        "probe",
        BASE,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render should succeed");
    assert!(rendered.contains("return &ext_g;"), "{rendered}");
}

/// `old = x; x = v; return old;` (`lui a5; ld a1; sd a0; mv a0,a1`). Spelled as
/// a plain variable, the value read was replaced by the stored one and the
/// store then deleted. The order of the read and the write is not checked here:
/// materialization does not yet count a `Store` as a write to a global.
#[test]
fn a_load_followed_by_a_store_to_the_symbol_keeps_the_store() {
    let mut options = preview_options_for(CallingConvention::RiscV64);
    relocate(&mut options, BASE + 4, "ext_g");
    relocate(&mut options, BASE + 8, "ext_g");
    global(&mut options, 0x200010, "ext_g", 8);
    let a0 = reg(0x2050, 8);
    let a1 = reg(0x2058, 8);
    let a5 = reg(0x2078, 8);
    let low = uniq(0x100, 8);
    let load_pointer = uniq(0x108, 8);
    let store_pointer = uniq(0x110, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(a5.clone()),
                vec![cst(0x200000, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Copy,
                Some(low.clone()),
                vec![cst(0x10, 8)],
            ),
            at(
                2,
                BASE + 4,
                PcodeOpcode::IntAdd,
                Some(load_pointer.clone()),
                vec![a5.clone(), low.clone()],
            ),
            at(
                3,
                BASE + 4,
                PcodeOpcode::Load,
                Some(a1.clone()),
                vec![cst(3, 8), load_pointer],
            ),
            at(
                4,
                BASE + 8,
                PcodeOpcode::IntAdd,
                Some(store_pointer.clone()),
                vec![a5, low],
            ),
            at(
                5,
                BASE + 8,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), store_pointer, a0.clone()],
            ),
            at(6, BASE + 12, PcodeOpcode::Copy, Some(a0), vec![a1]),
            at(7, BASE + 16, PcodeOpcode::Return, None, vec![cst(0, 8)]),
        ],
        &options,
    );
    assert!(rendered.contains("ext_g = param_1;"), "{rendered}");
    assert!(!rendered.contains("return param_1;"), "{rendered}");
}

/// An undefined symbol has no size, but a mapped location above it is not part
/// of it: a GOT slot the loader did not record keeps yielding the address.
#[test]
fn a_mapped_slot_is_not_an_offset_into_an_unsized_symbol() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.global_names.insert(0x1000, "ext_s".to_string());
    options.sections = vec![(0x300000, 0x300100)];
    let rendered = relocated_load(&mut options, 0x300000, "ext_s");
    assert!(rendered.contains("return &ext_s;"), "{rendered}");
}

/// x86-64 `%rsp` and `%rbx`.
const RSP: u64 = 0x20;
const RBX: u64 = 0x18;

/// Two external symbols the loader places 8 bytes apart.
const EXT_A: u64 = 0x101000;
const EXT_B: u64 = 0x101008;

/// Name `name` at `site` and say what the relocated field refers to.
fn operand(
    options: &mut MlilPreviewOptions,
    site: u64,
    name: &str,
    kind: RelocationOperandKind,
    addend: i64,
    value: i64,
) {
    relocate(options, site, name);
    options.relocation_operands.insert(
        site,
        RelocationOperand {
            kind,
            addend,
            value,
        },
    );
}

fn external_options() -> MlilPreviewOptions {
    let mut options = sysv_options();
    options.global_names.insert(EXT_A, "ext_a".to_string());
    options.global_names.insert(EXT_B, "ext_b".to_string());
    options
}

/// A register and a RAM operand in the runtime's space numbering, where space
/// 3 is memory.
fn runtime_reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    }
}

fn ram(address: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        ..reg(address, size)
    }
}

fn ret(seq_num: u32, address: u64) -> PcodeOp {
    at(seq_num, address, PcodeOpcode::Return, None, vec![cst(0, 8)])
}

/// `mov ext_a+0x8(,%rdi,4), %eax`: the address the field ends up with is
/// `ext_b`'s, but the relocation says `ext_a`.
#[test]
fn an_indexed_external_access_keeps_its_own_symbol() {
    let mut options = external_options();
    let value = EXT_B as i64;
    operand(
        &mut options,
        BASE + 3,
        "ext_a",
        RelocationOperandKind::Absolute,
        8,
        value,
    );
    let index = uniq(0x100, 8);
    let pointer = uniq(0x108, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntMult,
                Some(index.clone()),
                vec![reg(RDI, 8), cst(4, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![cst(value, 8), index],
            ),
            at(
                2,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 4)),
                vec![cst(3, 8), pointer],
            ),
            ret(3, BASE + 7),
        ],
        &options,
    );
    assert!(rendered.contains("ext_a"), "{rendered}");
    assert!(!rendered.contains("ext_b"), "{rendered}");
}

/// `mov ext_a+0x8(%rip), %eax` is a direct memory operand, not a `Load`.
#[test]
fn a_direct_memory_operand_reads_the_relocations_symbol() {
    let mut options = external_options();
    let site = BASE + 2;
    let field = (EXT_A + 4) as i64 - site as i64;
    operand(
        &mut options,
        site,
        "ext_a",
        RelocationOperandKind::PcRelative,
        4,
        field,
    );
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(runtime_reg(RAX, 4)),
                vec![ram(EXT_B, 4)],
            ),
            ret(1, BASE + 6),
        ],
        &options,
    );
    assert!(rendered.contains("&ext_a) + 8"), "{rendered}");
    assert!(!rendered.contains("ext_b"), "{rendered}");
}

/// The write through the same operand is kept and goes to the same place.
#[test]
fn a_direct_memory_operand_writes_the_relocations_symbol() {
    let mut options = external_options();
    let site = BASE + 2;
    let field = (EXT_A + 4) as i64 - site as i64;
    operand(
        &mut options,
        site,
        "ext_a",
        RelocationOperandKind::PcRelative,
        4,
        field,
    );
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(ram(EXT_B, 4)),
                vec![runtime_reg(RDI, 4)],
            ),
            ret(1, BASE + 6),
        ],
        &options,
    );
    assert!(rendered.contains("&ext_a) + 8) = "), "{rendered}");
}

/// i386 position-independent code: `add $_GLOBAL_OFFSET_TABLE_, %ebx`, then
/// `mov ext_s@GOTOFF+0xc(%ebx), %eax`. The GOT base plus the field is the
/// symbol's address.
#[test]
fn a_got_relative_access_names_the_symbol() {
    let mut options = sysv_options();
    let value = (EXT_A + 12) as i64;
    operand(
        &mut options,
        BASE + 2,
        "_GLOBAL_OFFSET_TABLE_",
        RelocationOperandKind::GotBase,
        3,
        3,
    );
    operand(
        &mut options,
        BASE + 8,
        "ext_s",
        RelocationOperandKind::GotRelative,
        12,
        value,
    );
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntAdd,
                Some(reg(RBX, 8)),
                vec![reg(RBX, 8), cst(3, 8)],
            ),
            at(
                1,
                BASE + 6,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![reg(RBX, 8), cst(value, 8)],
            ),
            at(
                2,
                BASE + 6,
                PcodeOpcode::Load,
                Some(reg(RAX, 4)),
                vec![cst(3, 8), pointer],
            ),
            ret(3, BASE + 12),
        ],
        &options,
    );
    assert!(rendered.contains("&ext_s) + 12"), "{rendered}");
}

/// `mov ext_g@GOT(%ebx), %eax` reads the symbol's address out of its slot.
#[test]
fn a_got_slot_read_through_a_register_names_the_symbol() {
    let mut options = sysv_options();
    operand(
        &mut options,
        BASE + 2,
        "ext_g",
        RelocationOperandKind::GotSlot,
        0,
        0,
    );
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![reg(RBX, 8), cst(0, 8)],
            ),
            at(
                1,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 8)),
                vec![cst(3, 8), pointer],
            ),
            ret(2, BASE + 6),
        ],
        &options,
    );
    assert!(rendered.contains("return &ext_g;"), "{rendered}");
}

/// The address of `%fs:tv@tpoff`, with the field the linker or loader left.
fn thread_local_pointer(options: &mut MlilPreviewOptions) -> (PcodeOp, Varnode) {
    operand(
        options,
        BASE + 5,
        "tv",
        RelocationOperandKind::ThreadOffset,
        0,
        -8,
    );
    let pointer = uniq(0x100, 8);
    let sum = at(
        0,
        BASE,
        PcodeOpcode::IntAdd,
        Some(pointer.clone()),
        vec![reg(FS_OFFSET, 8), cst(-8, 8)],
    );
    (sum, pointer)
}

#[test]
fn a_thread_local_load_reads_the_variable() {
    let mut options = sysv_options();
    let (sum, pointer) = thread_local_pointer(&mut options);
    let rendered = render(
        vec![
            sum,
            at(
                1,
                BASE,
                PcodeOpcode::Load,
                Some(reg(RAX, 8)),
                vec![cst(3, 8), pointer],
            ),
            ret(2, BASE + 9),
        ],
        &options,
    );
    assert!(
        rendered.contains("return *(unsigned long long *)(&tv);"),
        "{rendered}"
    );
}

/// A thread-local variable is in no symbol table the printer reads, and its
/// store is still an effect: written by name it must not be dropped as a local.
#[test]
fn a_thread_local_store_writes_the_variable() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    operand(
        &mut options,
        BASE + 2,
        "tv",
        RelocationOperandKind::ThreadAccess,
        0,
        0,
    );
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), reg(X1, 8), reg(X0, 4)],
            ),
            ret(1, BASE + 4),
        ],
        &options,
    );
    assert!(rendered.contains("tv = param_1;"), "{rendered}");
}

/// PowerPC and RISC-V form a thread-local address in a register first; the
/// relocation of the access still says which variable it is.
#[test]
fn a_thread_local_access_through_a_register_names_the_variable() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    operand(
        &mut options,
        BASE + 2,
        "tv",
        RelocationOperandKind::ThreadAccess,
        4,
        0,
    );
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Load,
                Some(reg(X0, 4)),
                vec![cst(3, 8), reg(X1, 8)],
            ),
            ret(1, BASE + 4),
        ],
        &options,
    );
    assert!(rendered.contains("&tv) + 4"), "{rendered}");
}

/// RV32 objects keep their `%lo` fields unapplied: `addi a5, a5, %lo(tbl)`
/// decodes as a move, and `add a0, a0, a5` then `lw` reads the table.
#[test]
fn an_unapplied_low_part_keeps_the_symbol_as_the_base() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    operand(
        &mut options,
        BASE + 4,
        "tbl",
        RelocationOperandKind::UnappliedLow,
        0,
        0,
    );
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(reg(X1, 8)),
                vec![cst(0, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Copy,
                Some(reg(X1, 8)),
                vec![reg(X1, 8)],
            ),
            at(
                2,
                BASE + 8,
                PcodeOpcode::IntAdd,
                Some(pointer.clone()),
                vec![reg(X0, 8), reg(X1, 8)],
            ),
            at(
                3,
                BASE + 12,
                PcodeOpcode::Load,
                Some(reg(X0, 4)),
                vec![cst(3, 8), pointer],
            ),
            ret(4, BASE + 16),
        ],
        &options,
    );
    assert!(rendered.contains("tbl"), "{rendered}");
}

/// An assembler-local label is a position, not a variable.
#[test]
fn an_assembler_local_label_names_no_access() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    let rendered = relocated_load(&mut options, 0x200000, ".L0 ");
    assert!(!rendered.contains("L0"), "{rendered}");
}

/// `call sym` with an unapplied displacement decodes as `push next; goto
/// next`; the pushed word is the return address, not a store of the program.
#[test]
fn an_unapplied_calls_return_address_is_not_stored() {
    let mut options = sysv_options();
    relocate(&mut options, BASE + 1, "sink");
    let next = BASE + 5;
    let function = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: BASE,
                successors: vec![1],
                ops: vec![
                    at(
                        0,
                        BASE,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(3, 8), reg(RSP, 8), cst(next as i64, 8)],
                    ),
                    at(1, BASE, PcodeOpcode::Branch, None, vec![ram(next, 8)]),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: next,
                successors: vec![],
                ops: vec![ret(2, next)],
            },
        ],
    };
    let rendered = render_mlil_preview(&function, "probe", BASE, &options)
        .expect("preview render should succeed");
    assert!(!rendered.contains(&next.to_string()), "{rendered}");
    assert!(!rendered.contains(&format!("{next:#x}")), "{rendered}");
}

/// The extent excludes the next instruction's first byte: a relocation there
/// (`bl sym`, RISC-V `call sym`) names nothing the access before it reads.
#[test]
fn a_link_time_access_does_not_take_a_relocation_at_the_next_instruction() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    relocate(&mut options, BASE + 8, "sink");
    let pointer = uniq(0x100, 8);
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Copy,
                Some(pointer.clone()),
                vec![cst(0x300000, 8)],
            ),
            at(
                1,
                BASE + 4,
                PcodeOpcode::Load,
                Some(reg(X0, 8)),
                vec![cst(3, 8), pointer],
            ),
            at(2, BASE + 8, PcodeOpcode::Call, None, vec![cst(0x101000, 8)]),
            ret(3, BASE + 12),
        ],
        &options,
    );
    // `sink` stays a callee; the loaded value is not its address.
    assert!(!rendered.contains("&sink"), "{rendered}");
    assert!(
        rendered.contains("0x300000") || rendered.contains("3145728"),
        "{rendered}"
    );
}

/// i386 PIC reuses one temporary for every GOT slot it loads
/// (`mov x@GOT(%ebx), %ecx; mov y@GOT(%ebx), %edx`). Following `%ecx` back
/// through the temporary must find the load that wrote it, not the later one.
#[test]
fn a_reused_temporary_keeps_each_got_slot_load_apart() {
    let mut options = sysv_options();
    for (site, name) in [(BASE + 2, "first"), (BASE + 8, "second")] {
        operand(
            &mut options,
            site,
            name,
            RelocationOperandKind::GotSlot,
            0,
            0,
        );
    }
    options.global_names.insert(EXT_A, "first".to_string());
    options.global_names.insert(EXT_B, "second".to_string());
    let slot = uniq(0x100, 8);
    let load = |seq, address, output| {
        at(
            seq,
            address,
            PcodeOpcode::Load,
            Some(output),
            vec![cst(3, 8), reg(RBX, 8)],
        )
    };
    let copy = |seq, address, output| {
        at(
            seq,
            address,
            PcodeOpcode::Copy,
            Some(output),
            vec![slot.clone()],
        )
    };
    let store = |seq, address, pointer, value| {
        at(
            seq,
            address,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), pointer, value],
        )
    };
    let rendered = render(
        vec![
            load(0, BASE, slot.clone()),
            copy(1, BASE, reg(RCX, 8)),
            load(2, BASE + 6, slot.clone()),
            copy(3, BASE + 6, reg(RDX, 8)),
            store(4, BASE + 12, reg(RCX, 8), reg(RSI, 8)),
            store(5, BASE + 14, reg(RDX, 8), reg(RDI, 8)),
            ret(6, BASE + 16),
        ],
        &options,
    );
    assert!(rendered.contains("first = "), "{rendered}");
    assert!(rendered.contains("second = "), "{rendered}");
}

/// A symbol without a declared address (an undefined `STT_OBJECT`) is not
/// storage the output declares, so a store to its name would be removed as a
/// write to an unread local. The store goes through its address instead.
#[test]
fn a_store_to_an_undeclared_symbol_is_kept() {
    let mut options = sysv_options();
    operand(
        &mut options,
        BASE + 2,
        "nowhere",
        RelocationOperandKind::Absolute,
        0,
        0x300000,
    );
    let rendered = render(
        vec![
            at(
                0,
                BASE,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), cst(0x300000, 8), reg(RSI, 8)],
            ),
            ret(1, BASE + 6),
        ],
        &options,
    );
    assert!(rendered.contains("= param_2;"), "{rendered}");
}
