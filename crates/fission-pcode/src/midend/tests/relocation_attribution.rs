//! Which memory access a code relocation may name.
//!
//! A relocation patches bytes of one instruction and describes one link-time
//! operand. Object files, `ld -r` output and `--emit-relocs` images keep them,
//! so the builder must not lend one to another instruction's access or to an
//! access whose address is only known at run time.

use super::*;

const BASE: u64 = 0x100000;

/// x86-64 register offsets.
const RAX: u64 = 0x0;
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
