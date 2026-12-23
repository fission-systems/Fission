use super::*;
use crate::PcodeOpcode;
use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::packers::detect_vm_protection;
use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};

const DISPATCHER: u64 = 0x1000;
const HANDLER_BASE: u64 = 0x1100;
const HANDLER_STRIDE: u64 = 0x80;
const TABLE_VA: u64 = 0x2000;
const BYTECODE_VA: u64 = 0x2100;
const CALLEE_VA: u64 = 0x3400;

const PUSH_IMM: u8 = 0;
const PUSH_VREG: u8 = 1;
const POP_VREG: u8 = 2;
const ADD: u8 = 3;
const SUB: u8 = 4;
const XOR: u8 = 5;
const LOAD64: u8 = 6;
const STORE64: u8 = 7;
const RETURN: u8 = 8;
const JUMP_REL: u8 = 9;
const JUMP_IF_ZERO_REL: u8 = 10;
const CALL_REL: u8 = 11;
const OPERAND_WIDTH: u8 = 8;

fn section(
    name: &str,
    va: u64,
    off: u64,
    size: u64,
    executable: bool,
    writable: bool,
) -> SectionInfo {
    SectionInfo {
        name: name.to_string(),
        virtual_address: va,
        virtual_size: size,
        file_offset: off,
        file_size: size,
        is_executable: executable,
        is_readable: true,
        is_writable: writable,
    }
}

fn function(name: &str, address: u64, size: u64, source_section: &str) -> FunctionInfo {
    FunctionInfo {
        name: name.to_string(),
        address,
        size,
        is_export: false,
        is_import: false,
        origin: Some("test".to_string()),
        kind: Some("code".to_string()),
        source_section: Some(source_section.to_string()),
        external_library: None,
        is_thunk_like: false,
        thunk_target: None,
    }
}

/// Minimal x86-64 encoder for the synthetic handler stubs. It keeps the
/// fixture independent of one hardcoded context register/offset layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reg(u8);

const RAX: Reg = Reg(0);
const RCX: Reg = Reg(1);
const RDX: Reg = Reg(2);
const R8: Reg = Reg(8);

fn parse_register(name: &str) -> Reg {
    match name.trim().to_ascii_uppercase().as_str() {
        "RAX" => Reg(0),
        "RCX" => Reg(1),
        "RDX" => Reg(2),
        "RBX" => Reg(3),
        "RSP" => Reg(4),
        "RBP" => Reg(5),
        "RSI" => Reg(6),
        "RDI" => Reg(7),
        "R8" => Reg(8),
        "R9" => Reg(9),
        "R10" => Reg(10),
        "R11" => Reg(11),
        "R12" => Reg(12),
        "R13" => Reg(13),
        "R14" => Reg(14),
        "R15" => Reg(15),
        other => panic!("unsupported synthetic VM register {other}"),
    }
}

struct Asm {
    code: Vec<u8>,
}

impl Asm {
    fn new() -> Self {
        Self { code: Vec::new() }
    }

    fn emit_rex(&mut self, w: bool, r: bool, x: bool, b: bool) {
        let rex = 0x40 | ((w as u8) << 3) | ((r as u8) << 2) | ((x as u8) << 1) | (b as u8);
        if rex != 0x40 {
            self.code.push(rex);
        }
    }

    fn rr(&mut self, opcode: &[u8], reg_field: Reg, w: bool, rm: Reg) {
        self.emit_rex(w, reg_field.0 >= 8, false, rm.0 >= 8);
        self.code.extend_from_slice(opcode);
        self.code.push(0xC0 | ((reg_field.0 & 7) << 3) | (rm.0 & 7));
    }

    fn mem(&mut self, opcode: &[u8], reg_field: Reg, w: bool, base: Reg, disp: i32) {
        let base_low = base.0 & 7;
        let needs_sib = base_low == 4;
        let rm = if needs_sib { 4 } else { base_low };
        let (mod_bits, disp_bytes) = if disp == 0 && base_low != 5 {
            (0u8, Vec::new())
        } else if (-128..=127).contains(&disp) {
            (1u8, vec![disp as i8 as u8])
        } else {
            (2u8, disp.to_le_bytes().to_vec())
        };
        self.emit_rex(w, reg_field.0 >= 8, false, base.0 >= 8);
        self.code.extend_from_slice(opcode);
        self.code
            .push((mod_bits << 6) | ((reg_field.0 & 7) << 3) | rm);
        if needs_sib {
            self.code.push(0x24);
        }
        self.code.extend_from_slice(&disp_bytes);
    }

    fn alu_imm8(&mut self, digit: u8, reg: Reg, imm: i8) {
        self.emit_rex(true, false, false, reg.0 >= 8);
        self.code.push(0x83);
        self.code.push(0xC0 | (digit << 3) | (reg.0 & 7));
        self.code.push(imm as u8);
    }

    fn add_rr(&mut self, dst: Reg, src: Reg) {
        self.rr(&[0x03], dst, true, src);
    }

    fn test_rr(&mut self, reg: Reg) {
        self.rr(&[0x85], reg, true, reg);
    }

    fn imul_rr(&mut self, dst: Reg, src: Reg) {
        self.rr(&[0x0F, 0xAF], dst, true, src);
    }

    fn load_ctx(&mut self, dst: Reg, base: Reg, offset: u64) {
        self.mem(&[0x8B], dst, true, base, offset as i32);
    }

    fn store_ctx(&mut self, base: Reg, offset: u64, src: Reg) {
        self.mem(&[0x89], src, true, base, offset as i32);
    }

    fn load_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.mem(&[0x8B], dst, true, base, disp);
    }

    fn store_mem(&mut self, base: Reg, disp: i32, src: Reg) {
        self.mem(&[0x89], src, true, base, disp);
    }

    fn alu_mem(&mut self, opcode: u8, dst: Reg, base: Reg, disp: i32) {
        self.mem(&[opcode], dst, true, base, disp);
    }

    fn add_imm8(&mut self, reg: Reg, imm: i8) {
        self.alu_imm8(0, reg, imm);
    }

    fn sub_imm8(&mut self, reg: Reg, imm: i8) {
        self.alu_imm8(5, reg, imm);
    }

    fn sete_al(&mut self) {
        self.rr(&[0x0F, 0x94], Reg(0), false, Reg(0));
    }

    fn movzx_eax_al(&mut self) {
        self.rr(&[0x0F, 0xB6], RAX, false, Reg(0));
    }

    fn call_reg(&mut self, reg: Reg) {
        self.rr(&[0xFF], Reg(2), false, reg);
    }

    fn ret(&mut self) {
        self.code.push(0xC3);
    }
}

fn handler_body(index: u8, layout: &VmContextLayout, operand_width: u8) -> Vec<u8> {
    let base = parse_register(&layout.ctx_register);
    let vsp = layout.vsp_offset;
    let vip = layout.vip_offset;
    let vreg = layout.vreg_offset;
    let width = operand_width as i8;
    let mut a = Asm::new();
    match index {
        // Push an 8-byte bytecode operand: [vsp-=8] = *(u64*)vip; vip += 8.
        PUSH_IMM => {
            a.load_ctx(RCX, base, vsp);
            a.sub_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
            a.load_ctx(RDX, base, vip);
            a.load_mem(RAX, RDX, 0);
            a.add_imm8(RDX, 8);
            a.store_ctx(base, vip, RDX);
            a.store_mem(RCX, 0, RAX);
        }
        // Push the VM scratch virtual register.
        PUSH_VREG => {
            a.load_ctx(RCX, base, vsp);
            a.sub_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
            a.load_ctx(RAX, base, vreg);
            a.store_mem(RCX, 0, RAX);
        }
        // Pop the VM scratch virtual register.
        POP_VREG => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(RAX, RCX, 0);
            a.store_ctx(base, vreg, RAX);
            a.add_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
        }
        // Binary stack operations: pop two values, push the result.
        ADD | SUB | XOR => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(RAX, RCX, 0);
            let opcode = match index {
                ADD => 0x03,
                SUB => 0x2B,
                XOR => 0x33,
                _ => unreachable!(),
            };
            a.alu_mem(opcode, RAX, RCX, 8);
            a.add_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
            a.store_mem(RCX, 0, RAX);
        }
        // Load64: replace the top-of-stack address with the value it points to.
        LOAD64 => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(RAX, RCX, 0);
            a.load_mem(RAX, RAX, 0);
            a.store_mem(RCX, 0, RAX);
        }
        // Store64: pop value then address and store.
        STORE64 => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(RAX, RCX, 0);
            a.load_mem(RDX, RCX, 8);
            a.store_mem(RDX, 0, RAX);
            a.add_imm8(RCX, 0x10);
            a.store_ctx(base, vsp, RCX);
        }
        // Return: pop the VM stack top into RAX and `ret`.
        RETURN => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(RAX, RCX, 0);
            a.add_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
            a.ret();
        }
        // Unconditional relative jump: vip = (vip + width) + *(width*)vip.
        JUMP_REL => {
            a.load_ctx(RCX, base, vip);
            a.load_mem(RDX, RCX, 0);
            a.add_imm8(RCX, width);
            a.add_rr(RCX, RDX);
            a.store_ctx(base, vip, RCX);
        }
        // Branchless conditional jump: pop cond, then
        // vip = (vip + width) + is_zero(cond) * *(width*)vip.
        JUMP_IF_ZERO_REL => {
            a.load_ctx(RCX, base, vsp);
            a.load_mem(R8, RCX, 0);
            a.add_imm8(RCX, 8);
            a.store_ctx(base, vsp, RCX);
            a.load_ctx(RCX, base, vip);
            a.load_mem(RDX, RCX, 0);
            a.test_rr(R8);
            a.sete_al();
            a.movzx_eax_al();
            a.add_imm8(RCX, width);
            a.imul_rr(RAX, RDX);
            a.add_rr(RCX, RAX);
            a.store_ctx(base, vip, RCX);
        }
        // Relative guest call: vip advances past the operand and the handler
        // calls (vip + width) + *(width*)vip, then resumes dispatch.
        CALL_REL => {
            a.load_ctx(RCX, base, vip);
            a.load_mem(RDX, RCX, 0);
            a.add_imm8(RCX, width);
            a.store_ctx(base, vip, RCX);
            a.add_rr(RDX, RCX);
            a.call_reg(RDX);
        }
        other => panic!("unknown synthetic handler kind {other}"),
    }
    a.code
}

fn handler_code(
    kind: u8,
    address: u64,
    layout: &VmContextLayout,
    operand_width: u8,
    override_code: Option<&[u8]>,
) -> Vec<u8> {
    let mut code = match override_code {
        Some(replacement) => replacement.to_vec(),
        None => handler_body(kind, layout, operand_width),
    };
    if override_code.is_none() && kind != RETURN {
        let next = address + code.len() as u64 + 5;
        let rel = (DISPATCHER as i64 - next as i64) as i32;
        code.push(0xE9);
        code.extend_from_slice(&rel.to_le_bytes());
    }
    assert!(
        code.len() <= HANDLER_STRIDE as usize,
        "handler kind {kind} is {} bytes, larger than stride {HANDLER_STRIDE}",
        code.len()
    );
    code
}

fn dispatcher_code() -> Vec<u8> {
    // mov rbp,rdi; loop: mov rsi,[rbp+8]; movzx eax,byte [rsi]; inc rsi;
    // mov [rbp+8],rsi; jmp qword ptr [rax*8 + TABLE_VA]
    let mut code = vec![
        0x48, 0x89, 0xFD, // mov rbp, rdi
        0x48, 0x8B, 0x75, 0x08, // mov rsi, [rbp+8]
        0x0F, 0xB6, 0x06, // movzx eax, byte [rsi]
        0x48, 0xFF, 0xC6, // inc rsi
        0x48, 0x89, 0x75, 0x08, // mov [rbp+8], rsi
        0xFF, 0x24, 0xC5, // jmp qword [rax*8 + disp32]
    ];
    code.extend_from_slice(&(TABLE_VA as u32).to_le_bytes());
    code
}

fn identity_opcode_map() -> Vec<u8> {
    (0..=CALL_REL).collect()
}

fn opcode_for(map: &[u8], kind: u8) -> u8 {
    map.iter()
        .position(|candidate| *candidate == kind)
        .expect("handler kind present in opcode map") as u8
}

fn synthetic_vm(bytecode: &[u8]) -> LoadedBinary {
    synthetic_vm_with_spec(
        bytecode,
        &VmContextLayout::default(),
        &identity_opcode_map(),
        OPERAND_WIDTH,
        None,
    )
}

fn synthetic_vm_with_override(
    bytecode: &[u8],
    override_slot: u8,
    replacement: Vec<u8>,
) -> LoadedBinary {
    synthetic_vm_with_spec(
        bytecode,
        &VmContextLayout::default(),
        &identity_opcode_map(),
        OPERAND_WIDTH,
        Some((override_slot, replacement)),
    )
}

fn synthetic_vm_with_spec(
    bytecode: &[u8],
    layout: &VmContextLayout,
    opcode_to_kind: &[u8],
    operand_width: u8,
    handler_override: Option<(u8, Vec<u8>)>,
) -> LoadedBinary {
    let mut data = vec![0u8; 0x3000];
    let dispatch = dispatcher_code();
    data[..dispatch.len()].copy_from_slice(&dispatch);
    let mut functions = vec![function(
        "vm_dispatch",
        DISPATCHER,
        dispatch.len() as u64,
        ".vmp0",
    )];
    for (slot, kind) in opcode_to_kind.iter().copied().enumerate() {
        let slot = slot as u8;
        let address = HANDLER_BASE + u64::from(slot) * HANDLER_STRIDE;
        let override_code = match handler_override.as_ref() {
            Some((overridden, replacement)) if *overridden == slot => Some(replacement.as_slice()),
            _ => None,
        };
        let code = handler_code(kind, address, layout, operand_width, override_code);
        let at = (address - DISPATCHER) as usize;
        data[at..at + code.len()].copy_from_slice(&code);
        functions.push(function(
            &format!("vm_handler_{slot}"),
            address,
            code.len() as u64,
            ".vmp0",
        ));
        let table_at = 0x1000 + usize::from(slot) * 8;
        data[table_at..table_at + 8].copy_from_slice(&address.to_le_bytes());
    }
    // A tiny native callee used by the CallRel tests.
    data[0x2400] = 0xC3;
    functions.push(function("vm_callee", CALLEE_VA, 1, ".text"));
    assert!(bytecode.len() <= 0x0F00);
    data[0x1100..0x1100 + bytecode.len()].copy_from_slice(bytecode);

    let architecture = ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "x86-64".to_string(),
    };
    let mut binary = LoadedBinaryBuilder::new("synthetic-vm".to_string(), DataBuffer::Heap(data))
        .format("PE64")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(DISPATCHER)
        .architecture(architecture)
        .arch_spec("x86:LE:64:default")
        .add_sections([
            section(".vmp0", 0x1000, 0, 0x1000, true, false),
            section(".vmpdata", 0x2000, 0x1000, 0x1000, false, true),
            section(".text", 0x3000, 0x2000, 0x1000, true, false),
        ])
        .add_functions(functions)
        .build()
        .expect("build synthetic VM image");
    binary.vm_protection = Some(detect_vm_protection(&binary).into());
    binary
}

fn emit_opcode(bytecode: &mut Vec<u8>, map: &[u8], kind: u8) {
    bytecode.push(opcode_for(map, kind));
}

fn push_imm_with_map(bytecode: &mut Vec<u8>, map: &[u8], value: u64) {
    emit_opcode(bytecode, map, PUSH_IMM);
    bytecode.extend_from_slice(&value.to_le_bytes());
}

fn push_imm(bytecode: &mut Vec<u8>, value: u64) {
    push_imm_with_map(bytecode, &identity_opcode_map(), value);
}

fn emit_relative_with_map(
    bytecode: &mut Vec<u8>,
    map: &[u8],
    kind: u8,
    operand_width: u8,
    target: u64,
) {
    let op_address = BYTECODE_VA + bytecode.len() as u64;
    let next_address = op_address + 1 + u64::from(operand_width);
    let displacement = target as i128 - next_address as i128;
    let displacement = displacement as i64;
    emit_opcode(bytecode, map, kind);
    let raw = displacement.to_le_bytes();
    bytecode.extend_from_slice(&raw[..usize::from(operand_width)]);
}

fn emit_relative(bytecode: &mut Vec<u8>, kind: u8, target: u64) {
    emit_relative_with_map(
        bytecode,
        &identity_opcode_map(),
        kind,
        OPERAND_WIDTH,
        target,
    );
}

#[test]
fn discovers_handler_table_and_extracts_every_handler_semantic() {
    let binary = synthetic_vm(&[RETURN]);
    assert_eq!(
        binary.vm_protection.as_ref().map(|r| r.verdict),
        Some(fission_loader::loader::packers::VmRecognitionVerdict::Protected)
    );
    let config = VmDevirtConfig::default();
    let layout = discover_handler_layout(&binary, &config)
        .expect("layout")
        .expect("some layout");
    assert_eq!(layout.handler_table, TABLE_VA);
    assert_eq!(layout.dispatcher_site, DISPATCHER + 17);
    assert_eq!(
        layout.handler_entries,
        (0..=CALL_REL)
            .map(|index| HANDLER_BASE + u64::from(index) * HANDLER_STRIDE)
            .collect::<Vec<_>>()
    );
    let analysis = analyze_vm_handlers(&binary, &config)
        .expect("analysis")
        .expect("some analysis");
    let ops: Vec<VmHandlerOp> = analysis.handlers.iter().map(|handler| handler.op).collect();
    assert_eq!(
        ops,
        vec![
            VmHandlerOp::PushImm { width: 8 },
            VmHandlerOp::PushVreg,
            VmHandlerOp::PopVreg,
            VmHandlerOp::Add,
            VmHandlerOp::Sub,
            VmHandlerOp::Xor,
            VmHandlerOp::Load64,
            VmHandlerOp::Store64,
            VmHandlerOp::Return,
            VmHandlerOp::JumpRel { width: 8 },
            VmHandlerOp::JumpIfZeroRel { width: 8 },
            VmHandlerOp::CallRel { width: 8 },
        ]
    );
    assert!(
        analysis
            .handlers
            .iter()
            .all(|handler| handler.lifted_op_count > 0)
    );
}

#[test]
fn decode_and_lower_linear_bytecode_to_validated_pcode_and_nir() {
    let mut bytecode = Vec::new();
    push_imm(&mut bytecode, 20);
    push_imm(&mut bytecode, 22);
    bytecode.push(ADD);
    bytecode.push(RETURN);
    let binary = synthetic_vm(&bytecode);
    let analysis = analyze_vm(&binary).expect("analysis").expect("vm");

    let instructions = decode_vm_bytecode(&analysis, BYTECODE_VA, &bytecode).expect("decode");
    assert_eq!(instructions.len(), 4);
    assert_eq!(instructions[0].op, VmInstructionOp::PushImm { value: 20 });
    assert_eq!(instructions[3].op, VmInstructionOp::Return);

    let pcode = lower_vm_instructions_to_pcode(&binary, &instructions).expect("lower");
    assert!(pcode.blocks.len() == 1);
    assert!(
        pcode.blocks[0]
            .ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::IntAdd)
    );
    assert!(
        pcode.blocks[0]
            .ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::Return)
    );

    let nir = render_vm_nir(&binary, &pcode, "vm_func", BYTECODE_VA).expect("render NIR");
    assert!(
        nir.contains("return 42"),
        "expected constant-folded return 42, got:\n{nir}"
    );
}

#[test]
fn lowering_models_virtual_register_and_memory_operations() {
    let mut bytecode = Vec::new();
    push_imm(&mut bytecode, 0x2f00);
    push_imm(&mut bytecode, 0x2a);
    bytecode.push(STORE64);
    push_imm(&mut bytecode, 0x2f00);
    bytecode.push(LOAD64);
    push_imm(&mut bytecode, 5);
    bytecode.push(POP_VREG);
    bytecode.push(PUSH_VREG);
    bytecode.push(SUB);
    push_imm(&mut bytecode, 7);
    bytecode.push(XOR);
    push_imm(&mut bytecode, 1);
    bytecode.push(ADD);
    bytecode.push(RETURN);

    let binary = synthetic_vm(&bytecode);
    let (instructions, pcode) = devirtualize_vm_bytecode(
        &binary,
        &analyze_vm(&binary).unwrap().unwrap(),
        BYTECODE_VA,
        &bytecode,
    )
    .expect("devirtualize");
    assert!(
        instructions
            .iter()
            .any(|i| matches!(i.op, VmInstructionOp::Store64))
    );
    let opcodes: Vec<PcodeOpcode> = pcode.blocks[0].ops.iter().map(|op| op.opcode).collect();
    for expected in [
        PcodeOpcode::Store,
        PcodeOpcode::Load,
        PcodeOpcode::IntSub,
        PcodeOpcode::IntXor,
        PcodeOpcode::IntAdd,
        PcodeOpcode::Return,
    ] {
        assert!(
            opcodes.contains(&expected),
            "missing {expected:?}: {opcodes:?}"
        );
    }
    let nir = render_vm_nir(&binary, &pcode, "vm_mem", BYTECODE_VA).expect("NIR");
    assert!(nir.contains("return"), "NIR should return a value:\n{nir}");
}

#[test]
fn conditional_diamond_lowers_to_pcode_basic_blocks_and_branch() {
    let mut bytecode = Vec::new();
    emit_opcode(&mut bytecode, &identity_opcode_map(), PUSH_VREG);
    let branch_op = bytecode.len();
    emit_relative(&mut bytecode, JUMP_IF_ZERO_REL, BYTECODE_VA + 20);
    assert_eq!(branch_op, 1);
    push_imm(&mut bytecode, 7);
    bytecode.push(RETURN);
    assert_eq!(bytecode.len(), 20);
    push_imm(&mut bytecode, 9);
    bytecode.push(RETURN);
    assert_eq!(bytecode.len(), 30);

    let binary = synthetic_vm(&bytecode);
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    let instructions = decode_vm_bytecode(&analysis, BYTECODE_VA, &bytecode).expect("decode");
    let branch = instructions
        .iter()
        .find(|instruction| matches!(instruction.op, VmInstructionOp::JumpIfZeroRel { .. }))
        .expect("decoded conditional branch");
    assert_eq!(
        branch.op,
        VmInstructionOp::JumpIfZeroRel {
            target: BYTECODE_VA + 20
        }
    );

    let pcode = lower_vm_instructions_to_pcode(&binary, &instructions).expect("lower");
    assert_eq!(
        pcode.blocks.len(),
        3,
        "diamond must split into three blocks"
    );
    assert_eq!(pcode.blocks[0].start_address, BYTECODE_VA);
    assert_eq!(pcode.blocks[1].start_address, BYTECODE_VA + 10);
    assert_eq!(pcode.blocks[2].start_address, BYTECODE_VA + 20);
    assert_eq!(pcode.blocks[0].successors, vec![2, 1]);
    assert!(pcode.blocks[1].successors.is_empty());
    assert!(pcode.blocks[2].successors.is_empty());
    assert!(
        pcode.blocks[0]
            .ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::CBranch)
    );
    let nir = render_vm_nir(&binary, &pcode, "vm_branch", BYTECODE_VA).expect("NIR");
    assert!(nir.contains("return 7;"), "missing true arm:\n{nir}");
    assert!(nir.contains("return 9;"), "missing false arm:\n{nir}");
    assert!(
        nir.contains("if (") || nir.contains("?"),
        "expected structured conditional:\n{nir}"
    );
}

#[test]
fn loop_bytecode_lowers_to_cfg_with_back_edge_and_nir_loop() {
    let counter_addr = 0x2f08u64;
    let acc_addr = 0x2f00u64;
    let mut bytecode = Vec::new();

    // acc = 0
    push_imm(&mut bytecode, acc_addr);
    push_imm(&mut bytecode, 0);
    bytecode.push(STORE64);
    // counter = 3
    push_imm(&mut bytecode, counter_addr);
    push_imm(&mut bytecode, 3);
    bytecode.push(STORE64);

    let header = BYTECODE_VA + bytecode.len() as u64;
    push_imm(&mut bytecode, counter_addr);
    bytecode.push(LOAD64);
    let branch_index = bytecode.len();
    emit_relative(
        &mut bytecode,
        JUMP_IF_ZERO_REL,
        0, // patched once the exit block address is known
    );

    // acc += counter
    push_imm(&mut bytecode, acc_addr);
    push_imm(&mut bytecode, acc_addr);
    bytecode.push(LOAD64);
    push_imm(&mut bytecode, counter_addr);
    bytecode.push(LOAD64);
    bytecode.push(ADD);
    bytecode.push(STORE64);
    // counter = counter - 1
    push_imm(&mut bytecode, counter_addr);
    push_imm(&mut bytecode, 1);
    push_imm(&mut bytecode, counter_addr);
    bytecode.push(LOAD64);
    bytecode.push(SUB);
    bytecode.push(STORE64);
    emit_relative(&mut bytecode, JUMP_REL, header);

    let exit = BYTECODE_VA + bytecode.len() as u64;
    push_imm(&mut bytecode, acc_addr);
    bytecode.push(LOAD64);
    bytecode.push(RETURN);

    // Patch the forward conditional branch target to the exit block.
    let next = BYTECODE_VA + branch_index as u64 + 1 + u64::from(OPERAND_WIDTH);
    let disp = (exit as i128 - next as i128) as i64;
    bytecode[branch_index + 1..branch_index + 9].copy_from_slice(&disp.to_le_bytes());

    let binary = synthetic_vm(&bytecode);
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    let instructions = decode_vm_bytecode(&analysis, BYTECODE_VA, &bytecode).expect("decode");
    let pcode = lower_vm_instructions_to_pcode(&binary, &instructions).expect("lower");
    assert!(
        pcode.blocks.len() >= 4,
        "loop needs init/header/body/exit blocks"
    );
    let header_block = pcode
        .blocks
        .iter()
        .position(|block| block.start_address == header)
        .expect("header block");
    let body_block = pcode
        .blocks
        .iter()
        .position(|block| block.ops.iter().any(|op| op.opcode == PcodeOpcode::Branch))
        .expect("body block with backward branch");
    let exit_block = pcode
        .blocks
        .iter()
        .position(|block| block.start_address == exit)
        .expect("exit block");
    assert!(
        pcode.blocks[header_block]
            .successors
            .contains(&(body_block as u32))
    );
    assert!(
        pcode.blocks[header_block]
            .successors
            .contains(&(exit_block as u32))
    );
    assert_eq!(
        pcode.blocks[body_block].successors,
        vec![header_block as u32]
    );

    let nir = render_vm_nir(&binary, &pcode, "vm_loop", BYTECODE_VA).expect("NIR");
    assert!(
        nir.contains("while (") || nir.contains("do {"),
        "expected structured loop in NIR:\n{nir}"
    );
    assert!(nir.contains("return"), "loop result must return:\n{nir}");
}

#[test]
fn relative_call_lowers_to_pcode_call_with_decoded_guest_target() {
    let mut bytecode = Vec::new();
    emit_relative(&mut bytecode, CALL_REL, CALLEE_VA);
    push_imm(&mut bytecode, 5);
    bytecode.push(RETURN);

    let binary = synthetic_vm(&bytecode);
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    let instructions = decode_vm_bytecode(&analysis, BYTECODE_VA, &bytecode).expect("decode");
    assert!(matches!(
        instructions[0].op,
        VmInstructionOp::CallRel { target } if target == CALLEE_VA
    ));
    let pcode = lower_vm_instructions_to_pcode(&binary, &instructions).expect("lower");
    assert_eq!(pcode.blocks.len(), 1);
    let call = pcode.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Call)
        .expect("p-code Call");
    assert_eq!(call.inputs.len(), 1);
    assert!(call.inputs[0].is_constant);
    assert_eq!(call.inputs[0].offset, CALLEE_VA);
    let nir = render_vm_nir(&binary, &pcode, "vm_call", BYTECODE_VA).expect("NIR");
    assert!(
        nir.contains("sub_3400(") || nir.contains("vm_callee(") || nir.contains("call"),
        "expected callee call in NIR:\n{nir}"
    );
}

#[test]
fn branch_and_stack_errors_are_typed() {
    let binary = synthetic_vm(&[RETURN]);
    let analysis = analyze_vm(&binary).unwrap().unwrap();

    // Jump target outside the bytecode stream.
    let mut out_of_range = Vec::new();
    emit_relative(&mut out_of_range, JUMP_REL, BYTECODE_VA + 0x400);
    let err = decode_vm_bytecode(&analysis, BYTECODE_VA, &out_of_range)
        .expect_err("out-of-range jump must fail");
    assert!(
        matches!(err, VmDevirtError::UnsupportedBytecode { .. }),
        "{err:?}"
    );

    // A branch into the middle of an instruction overlaps an existing range.
    let mut overlap = Vec::new();
    // PushImm immediate bytes place a valid Return opcode at +2.
    push_imm(&mut overlap, u64::from(RETURN) << 16);
    emit_relative(&mut overlap, JUMP_REL, BYTECODE_VA + 2);
    let err = decode_vm_bytecode(&analysis, BYTECODE_VA, &overlap)
        .expect_err("overlapping decode must fail");
    match err {
        VmDevirtError::UnsupportedBytecode { reason, .. } => {
            assert!(reason.contains("overlaps"), "{reason}");
        }
        other => panic!("expected UnsupportedBytecode, got {other:?}"),
    }

    // An unbalanced VM stack cannot cross a basic-block boundary.
    let mut unbalanced = Vec::new();
    push_imm(&mut unbalanced, 5);
    emit_relative(&mut unbalanced, JUMP_REL, BYTECODE_VA);
    let binary = synthetic_vm(&unbalanced);
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    let instructions =
        decode_vm_bytecode(&analysis, BYTECODE_VA, &unbalanced).expect("decode loop");
    let err = lower_vm_instructions_to_pcode(&binary, &instructions)
        .expect_err("unbalanced stack must fail");
    match err {
        VmDevirtError::UnsupportedBytecode { reason, .. } => {
            assert!(reason.contains("basic-block boundary"), "{reason}");
        }
        other => panic!("expected UnsupportedBytecode, got {other:?}"),
    }
}

#[test]
fn unknown_opcode_and_truncated_operand_are_typed_errors() {
    let binary = synthetic_vm(&[RETURN]);
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    let err = decode_vm_bytecode(&analysis, BYTECODE_VA, &[0xFF]).expect_err("unknown opcode");
    assert!(
        matches!(err, VmDevirtError::UnsupportedBytecode { .. }),
        "{err:?}"
    );

    let err =
        decode_vm_bytecode(&analysis, BYTECODE_VA, &[PUSH_IMM, 1, 2]).expect_err("truncated imm");
    assert!(
        matches!(err, VmDevirtError::UnsupportedBytecode { .. }),
        "{err:?}"
    );
}

#[test]
fn unrecognized_handler_stub_is_reported_as_typed_handler_error() {
    // Replace the Add handler with `nop; jmp dispatcher` so lifting succeeds
    // but the symbolic effect does not match any modeled VM operation.
    let add_va = HANDLER_BASE + u64::from(ADD) * HANDLER_STRIDE;
    let rel = (DISPATCHER as i64 - (add_va + 6) as i64) as i32;
    let mut stub = vec![0x90, 0xE9];
    stub.extend_from_slice(&rel.to_le_bytes());
    let binary = synthetic_vm_with_override(&[RETURN], ADD, stub);
    let err = analyze_vm_handlers(&binary, &VmDevirtConfig::default())
        .expect_err("unrecognized handler must be typed error");
    match err {
        VmDevirtError::HandlerAnalysis { entry, reason } => {
            assert_eq!(entry, add_va);
            assert!(reason.contains("did not match"), "{reason}");
        }
        other => panic!("expected HandlerAnalysis, got {other:?}"),
    }
}

#[test]
fn handler_opcode_order_is_not_hardcoded() {
    let reversed: Vec<u8> = (0..=CALL_REL).rev().collect();
    let mut bytecode = Vec::new();
    push_imm_with_map(&mut bytecode, &reversed, 20);
    push_imm_with_map(&mut bytecode, &reversed, 22);
    emit_opcode(&mut bytecode, &reversed, ADD);
    emit_opcode(&mut bytecode, &reversed, RETURN);
    let binary = synthetic_vm_with_spec(
        &bytecode,
        &VmContextLayout::default(),
        &reversed,
        OPERAND_WIDTH,
        None,
    );
    let analysis = analyze_vm(&binary).unwrap().unwrap();
    assert_eq!(
        analysis.handlers[usize::from(opcode_for(&reversed, JUMP_REL))].op,
        VmHandlerOp::JumpRel { width: 8 }
    );
    assert_eq!(
        analysis.handlers[usize::from(opcode_for(&reversed, CALL_REL))].op,
        VmHandlerOp::CallRel { width: 8 }
    );
    let (_, pcode) =
        devirtualize_vm_bytecode(&binary, &analysis, BYTECODE_VA, &bytecode).expect("devirt");
    let nir = render_vm_nir(&binary, &pcode, "vm_permuted", BYTECODE_VA).expect("NIR");
    assert!(nir.contains("return 42"), "{nir}");
}

#[test]
fn alternate_context_layout_is_discovered_from_config_not_hardcoded() {
    let layout = VmContextLayout {
        ctx_register: "RDI".to_string(),
        vsp_offset: 0x18,
        vip_offset: 0x08,
        vreg_offset: 0x30,
    };
    let map = identity_opcode_map();
    let mut bytecode = Vec::new();
    push_imm_with_map(&mut bytecode, &map, 0x2f00);
    push_imm_with_map(&mut bytecode, &map, 0x2a);
    emit_opcode(&mut bytecode, &map, STORE64);
    push_imm_with_map(&mut bytecode, &map, 0x2f00);
    emit_opcode(&mut bytecode, &map, LOAD64);
    emit_opcode(&mut bytecode, &map, RETURN);
    let binary = synthetic_vm_with_spec(&bytecode, &layout, &map, OPERAND_WIDTH, None);
    let config = VmDevirtConfig {
        context: layout.clone(),
        ..VmDevirtConfig::default()
    };
    let analysis = analyze_vm_handlers(&binary, &config)
        .expect("analysis")
        .expect("some analysis");
    assert_eq!(analysis.context, layout);
    let ops: Vec<VmHandlerOp> = analysis.handlers.iter().map(|handler| handler.op).collect();
    assert_eq!(ops.len(), usize::from(CALL_REL) + 1);
    assert!(ops.contains(&VmHandlerOp::JumpRel { width: 8 }));
    assert!(ops.contains(&VmHandlerOp::JumpIfZeroRel { width: 8 }));
    assert!(ops.contains(&VmHandlerOp::CallRel { width: 8 }));
    let instructions = decode_vm_bytecode(&analysis, BYTECODE_VA, &bytecode).expect("decode");
    let pcode = lower_vm_instructions_to_pcode(&binary, &instructions).expect("lower");
    let nir = render_vm_nir(&binary, &pcode, "vm_alt_layout", BYTECODE_VA).expect("NIR");
    assert!(nir.contains("return"), "{nir}");
}

#[derive(Clone, Copy)]
enum RegisterTableTransform {
    Bswap,
    Ror22,
    SubImm,
    DirectJump,
}

fn encode_table_entry(transform: RegisterTableTransform, handler: u64) -> u64 {
    match transform {
        RegisterTableTransform::Bswap => handler.swap_bytes(),
        RegisterTableTransform::Ror22 => handler.rotate_left(22),
        RegisterTableTransform::SubImm => handler.wrapping_add(0x10),
        RegisterTableTransform::DirectJump => handler,
    }
}

/// Build a small register-base handler-table image in the shape of the real
/// VMProtect 2 calc-jmp (`lea r12,[table]; mov rdx,[r12+rax*8]; transform;
/// add rdx,reloc; jmp rdx`) without any protector-specific parser.
fn synthetic_register_table_vm(transform: RegisterTableTransform) -> (LoadedBinary, u64, Vec<u64>) {
    const CODE_VA: u64 = 0x1000;
    const FETCH_VA: u64 = 0x1007;
    const TABLE_VA: u64 = 0x1100;
    let handlers = vec![0x1200u64, 0x1210, 0x1220, 0x1230];
    let mut data = vec![0u8; 0x2000];
    let mut code = Vec::new();
    // lea r12, [rip + table - next]
    code.extend_from_slice(&[0x4C, 0x8D, 0x25]);
    let lea_disp = (TABLE_VA as i64 - (CODE_VA as i64 + 7)) as i32;
    code.extend_from_slice(&lea_disp.to_le_bytes());
    match transform {
        RegisterTableTransform::Bswap => {
            // mov rdx, [r12 + rax*8]; bswap rdx; add rdx, r13; jmp rdx
            code.extend_from_slice(&[
                0x49, 0x8B, 0x14, 0xC4, 0x48, 0x0F, 0xCA, 0x4C, 0x01, 0xEA, 0xFF, 0xE2,
            ]);
        }
        RegisterTableTransform::Ror22 => {
            // mov rdx, [r12 + rax*8]; ror rdx, 0x16; add rdx, r13; jmp rdx
            code.extend_from_slice(&[
                0x49, 0x8B, 0x14, 0xC4, 0x48, 0xC1, 0xCA, 0x16, 0x4C, 0x01, 0xEA, 0xFF, 0xE2,
            ]);
        }
        RegisterTableTransform::SubImm => {
            // mov rcx,[r12+rax*8]; sub rcx,0x10; add rcx,r13; jmp rcx
            code.extend_from_slice(&[
                0x49, 0x8B, 0x0C, 0xC4, 0x48, 0x81, 0xE9, 0x10, 0x00, 0x00, 0x00, 0x4C, 0x01, 0xE9,
                0xFF, 0xE1,
            ]);
        }
        RegisterTableTransform::DirectJump => {
            // jmp qword ptr [r12 + rax*8]
            code.extend_from_slice(&[0x41, 0xFF, 0x24, 0xC4]);
        }
    }
    data[..code.len()].copy_from_slice(&code);
    for (index, handler) in handlers.iter().enumerate() {
        let raw = encode_table_entry(transform, *handler);
        let at = (TABLE_VA - CODE_VA) as usize + index * 8;
        data[at..at + 8].copy_from_slice(&raw.to_le_bytes());
        let handler_at = (*handler - CODE_VA) as usize;
        data[handler_at] = 0xC3;
    }
    let architecture = ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "x86-64".to_string(),
    };
    let mut binary = LoadedBinaryBuilder::new(
        "synthetic-register-table".to_string(),
        DataBuffer::Heap(data),
    )
    .format("PE64")
    .is_64bit(true)
    .image_base(0x1000)
    .entry_point(CODE_VA)
    .architecture(architecture)
    .arch_spec("x86:LE:64:default")
    .add_sections([section(".vmp0", CODE_VA, 0, 0x2000, true, false)])
    .build()
    .expect("build register-table VM image");
    binary.vm_protection = Some(detect_vm_protection(&binary).into());
    assert_eq!(FETCH_VA, CODE_VA + 7);
    (binary, TABLE_VA, handlers)
}

#[test]
fn register_base_table_fetch_resolves_base_transform_and_relocation_delta() {
    for transform in [
        RegisterTableTransform::Bswap,
        RegisterTableTransform::Ror22,
        RegisterTableTransform::SubImm,
        RegisterTableTransform::DirectJump,
    ] {
        let (binary, expected_table, expected_handlers) = synthetic_register_table_vm(transform);
        let layout = discover_handler_layout(&binary, &VmDevirtConfig::default())
            .expect("layout discovery")
            .expect("register-base layout");
        assert_eq!(layout.handler_table, expected_table);
        assert_eq!(layout.handler_entries, expected_handlers);
        assert_eq!(layout.dispatcher_site, 0x1007);
    }
}

fn emit_jmp_rel32(out: &mut Vec<u8>, from_va: u64, to_va: u64) {
    let next = from_va + out.len() as u64 + 5;
    let disp = (to_va as i64 - next as i64) as i32;
    out.push(0xE9);
    out.extend_from_slice(&disp.to_le_bytes());
}

fn build_register_vm_binary(
    stubs: &[(u64, Vec<u8>)],
    tail_va: u64,
    tail_code: &[u8],
) -> LoadedBinary {
    const BASE_VA: u64 = 0x10000;
    const SIZE: usize = 0x4000;
    let mut data = vec![0u8; SIZE];
    for (va, bytes) in stubs {
        let off = (*va - BASE_VA) as usize;
        data[off..off + bytes.len()].copy_from_slice(bytes);
    }
    let tail_off = (tail_va - BASE_VA) as usize;
    data[tail_off..tail_off + tail_code.len()].copy_from_slice(tail_code);
    let architecture = ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "x86-64".to_string(),
    };
    LoadedBinaryBuilder::new("synthetic-reg-vm".to_string(), DataBuffer::Heap(data))
        .format("PE64")
        .is_64bit(true)
        .image_base(BASE_VA)
        .entry_point(BASE_VA)
        .architecture(architecture)
        .arch_spec("x86:LE:64:default")
        .add_sections([section(".vmp0", BASE_VA, 0, SIZE as u64, true, false)])
        .build()
        .expect("build register-VM test image")
}

#[test]
fn register_vm_handlers_trace_jumps_partial_regs_and_shared_tail() {
    const TAIL_VA: u64 = 0x12000;
    const CHUNK_VA: u64 = 0x11800;

    // Shared dispatch tail: mov al, [rsi]; mov rdx, [r12+rax*8]; jmp rdx
    let tail_code = [0x8A, 0x06, 0x49, 0x8B, 0x14, 0xC4, 0xFF, 0xE2];

    // Add64 split across a direct jump + pushfq; pop [rbp]
    let h_add = 0x10100;
    let mut add_bytes = vec![0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08]; // mov rax,[rbp]; add [rbp+8],rax
    emit_jmp_rel32(&mut add_bytes, h_add, CHUNK_VA);
    let mut add_chunk = vec![0x9C, 0x8F, 0x45, 0x00]; // pushfq; pop qword ptr [rbp]
    emit_jmp_rel32(&mut add_chunk, CHUNK_VA, TAIL_VA);

    // LoadReg8 -> 16-bit push: movzx eax,[rsi]; sub al,bl; inc rsi; mov al,[rax+rdi]; sub rbp,2; mov [rbp],ax
    let h_load_reg = 0x10200;
    let mut load_reg = vec![
        0x0F, 0xB6, 0x06, // movzx eax, byte ptr [rsi]
        0x28, 0xD8, // sub al, bl
        0x48, 0xFF, 0xC6, // inc rsi
        0x8A, 0x04, 0x38, // mov al, byte ptr [rax+rdi]
        0x48, 0x83, 0xED, 0x02, // sub rbp, 2
        0x66, 0x89, 0x45, 0x00, // mov word ptr [rbp], ax
    ];
    emit_jmp_rel32(&mut load_reg, h_load_reg, TAIL_VA);

    // PushImm4 -> 8-bit push encrypted: mov eax,[rsi]; sub eax,ebx; add rsi,4; sub rbp,8; mov [rbp],rax
    let h_push_imm = 0x10300;
    let mut push_imm = vec![
        0x8B, 0x06, // mov eax, dword ptr [rsi]
        0x29, 0xD8, // sub eax, ebx
        0x48, 0x83, 0xC6, 0x04, // add rsi, 4
        0x48, 0x83, 0xED, 0x08, // sub rbp, 8
        0x48, 0x89, 0x45, 0x00, // mov qword ptr [rbp], rax
    ];
    emit_jmp_rel32(&mut push_imm, h_push_imm, TAIL_VA);

    // Read64: mov rax,[rbp]; mov rax,[rax]; mov [rbp],rax
    let h_read = 0x10400;
    let mut read_bytes = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut read_bytes, h_read, TAIL_VA);

    // Write64: mov rax,[rbp]; mov rdx,[rbp+8]; add rbp,0x10; mov [rax],rdx
    let h_write = 0x10500;
    let mut write_bytes = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x55, 0x08, 0x48, 0x83, 0xC5, 0x10, 0x48, 0x89, 0x10,
    ];
    emit_jmp_rel32(&mut write_bytes, h_write, TAIL_VA);

    // Jump with stray `test rsi, rsi` (negative control: must NOT become LoadFlags).
    let h_jump = 0x10600;
    let mut jump_bytes = vec![
        0x48, 0x8B, 0x75, 0x00, // mov rsi, [rbp]
        0x48, 0x83, 0xC5, 0x08, // add rbp, 8
        0x48, 0x85, 0xF6, // test rsi, rsi
    ];
    emit_jmp_rel32(&mut jump_bytes, h_jump, TAIL_VA);

    // Call with stray `test rdx, rdx` (must be Call, NOT LoadFlags).
    let h_call = 0x10700;
    let mut call_bytes = vec![
        0x48, 0x8B, 0x55, 0x00, // mov rdx, [rbp]
        0x48, 0x83, 0xC5, 0x08, // add rbp, 8
        0x48, 0x85, 0xD2, // test rdx, rdx
        0xFF, 0xD2, // call rdx
    ];
    emit_jmp_rel32(&mut call_bytes, h_call, TAIL_VA);

    // LoadFlags: push qword ptr [rbp]; add rbp, 8; popfq
    let h_lflags = 0x10800;
    let mut lflags_bytes = vec![0xFF, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x9D];
    emit_jmp_rel32(&mut lflags_bytes, h_lflags, TAIL_VA);

    // Stray pop + test (negative control: must stay UNRESOLVED, NOT LoadFlags).
    let h_unknown = 0x10900;
    let mut unknown_bytes = vec![
        0x48, 0x8B, 0x55, 0x00, // mov rdx, [rbp]
        0x48, 0x83, 0xC5, 0x08, // add rbp, 8
        0x48, 0x85, 0xD2, // test rdx, rdx
    ];
    emit_jmp_rel32(&mut unknown_bytes, h_unknown, TAIL_VA);

    // Exit: ret
    let h_exit = 0x10A00;
    let exit_bytes = vec![0xC3];

    let entries = vec![
        h_add, h_load_reg, h_push_imm, h_read, h_write, h_jump, h_call, h_lflags, h_unknown, h_exit,
    ];
    let binary = build_register_vm_binary(
        &[
            (h_add, add_bytes),
            (CHUNK_VA, add_chunk),
            (h_load_reg, load_reg),
            (h_push_imm, push_imm),
            (h_read, read_bytes),
            (h_write, write_bytes),
            (h_jump, jump_bytes),
            (h_call, call_bytes),
            (h_lflags, lflags_bytes),
            (h_unknown, unknown_bytes),
            (h_exit, exit_bytes),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 2,
        handler_table: 0x13000,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    assert!(
        analysis.shared_tails.contains(&TAIL_VA),
        "expected shared tail {TAIL_VA:#x} in {:?}",
        analysis.shared_tails
    );
    let op_of = |addr: u64| {
        analysis
            .unique_handlers
            .iter()
            .find(|h| h.entry == addr)
            .expect("handler entry")
            .op
    };
    assert_eq!(
        op_of(h_add),
        Some(VmRegisterHandlerOp::Add {
            width: 8,
            pushes_flags: true
        })
    );
    assert_eq!(
        op_of(h_load_reg),
        Some(VmRegisterHandlerOp::LoadReg {
            width: 1,
            push_width: 2,
            encrypted_index: true
        })
    );
    assert_eq!(
        op_of(h_push_imm),
        Some(VmRegisterHandlerOp::PushImm {
            operand_width: 4,
            push_width: 8,
            encrypted: true
        })
    );
    assert_eq!(op_of(h_read), Some(VmRegisterHandlerOp::Read { width: 8 }));
    assert_eq!(
        op_of(h_write),
        Some(VmRegisterHandlerOp::Write { width: 8 })
    );
    assert_eq!(op_of(h_jump), Some(VmRegisterHandlerOp::Jump));
    assert_eq!(op_of(h_call), Some(VmRegisterHandlerOp::Call));
    assert_eq!(op_of(h_lflags), Some(VmRegisterHandlerOp::LoadFlags));
    assert_eq!(op_of(h_exit), Some(VmRegisterHandlerOp::Exit));
    assert_eq!(op_of(h_unknown), None);
    let unknown_entry = analysis
        .unique_handlers
        .iter()
        .find(|h| h.entry == h_unknown)
        .unwrap();
    assert!(unknown_entry.reason.is_some());
    assert_eq!(analysis.classified_count, 9);
    assert_eq!(analysis.unresolved_count, 1);
}

#[test]
fn register_vm_handler_layout_is_not_hardcoded_to_default_registers() {
    const TAIL_VA: u64 = 0x12000;
    // Shared tail: mov al, [r15]; mov rdx, [r12+rax*8]; jmp rdx
    let tail_code = [0x41, 0x8A, 0x07, 0x49, 0x8B, 0x14, 0xC4, 0xFF, 0xE2];
    // PushVsp64 using R14 as VSP: mov rax, r14; sub r14, 8; mov [r14], rax
    let h_push_vsp = 0x10100;
    let mut push_vsp = vec![
        0x4C, 0x89, 0xF0, // mov rax, r14
        0x49, 0x83, 0xEE, 0x08, // sub r14, 8
        0x49, 0x89, 0x06, // mov [r14], rax
    ];
    emit_jmp_rel32(&mut push_vsp, h_push_vsp, TAIL_VA);
    // Read64 using R14 as VSP: mov rax,[r14]; mov rax,[rax]; mov [r14],rax
    let h_read = 0x10200;
    let mut read_bytes = vec![
        0x49, 0x8B, 0x06, // mov rax, [r14]
        0x48, 0x8B, 0x00, // mov rax, [rax]
        0x49, 0x89, 0x06, // mov [r14], rax
    ];
    emit_jmp_rel32(&mut read_bytes, h_read, TAIL_VA);
    // Jump using R14 as VSP, R15 as VIP: mov r15,[r14]; add r14,8
    let h_jump = 0x10300;
    let mut jump_bytes = vec![
        0x4D, 0x8B, 0x3E, // mov r15, [r14]
        0x49, 0x83, 0xC6, 0x08, // add r14, 8
    ];
    emit_jmp_rel32(&mut jump_bytes, h_jump, TAIL_VA);

    let binary = build_register_vm_binary(
        &[
            (h_push_vsp, push_vsp),
            (h_read, read_bytes),
            (h_jump, jump_bytes),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 3,
        handler_table: 0x13000,
        handler_entries: vec![h_push_vsp, h_read, h_jump],
        pointer_size: 8,
    };
    let custom_regs = VmRegisterLayout {
        vsp: "R14".to_string(),
        vip: "R15".to_string(),
        vreg: "R10".to_string(),
        key: Some("R11".to_string()),
        table_base: Some("R12".to_string()),
        index: Some("RAX".to_string()),
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &custom_regs, 16)
        .expect("alternate register layout analysis");
    assert_eq!(analysis.classified_count, 3);
    assert_eq!(analysis.unresolved_count, 0);
    assert_eq!(
        analysis.unique_handlers[0].op,
        Some(VmRegisterHandlerOp::PushVsp { width: 8 })
    );
    assert_eq!(
        analysis.unique_handlers[1].op,
        Some(VmRegisterHandlerOp::Read { width: 8 })
    );
    assert_eq!(
        analysis.unique_handlers[2].op,
        Some(VmRegisterHandlerOp::Jump)
    );
}

#[test]
fn opcode_fetch_and_operand_transform_decode_rolling_key_and_preserve_upper_key_bits() {
    const BASE_VA: u64 = 0x10000;
    const TAIL_VA: u64 = 0x12000;
    const BYTECODE_VA: u64 = 0x13000;
    const ENTRY_VA: u64 = 0x10800;

    let rol8 = |x: u8, n: u32| x.rotate_left(n);
    let dec_op = |raw: u8, bl: u8| rol8(!(raw.wrapping_add(bl)), 1) ^ 0x7b;
    let enc_op = |op: u8, bl: u8| (!(op ^ 0x7b).rotate_right(1)).wrapping_sub(bl);

    // Shared forward fetch tail with `rol al, 1` (tests exact CF bit tracking):
    // mov al,[rsi]; add al,bl; not al; rol al,1; xor al,0x7b; lea rsi,[rsi+1];
    // add bl,al; movzx rax,al; mov rdx,[r12+rax*8]; jmp rdx
    let tail_code = [
        0x8A, 0x06, // mov al, [rsi]
        0x00, 0xD8, // add al, bl
        0xF6, 0xD0, // not al
        0xD0, 0xC0, // rol al, 1
        0x34, 0x7B, // xor al, 0x7b
        0x48, 0x8D, 0x76, 0x01, // lea rsi, [rsi + 1]
        0x00, 0xC3, // add bl, al
        0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
        0x49, 0x8B, 0x14, 0xC4, // mov rdx, [r12 + rax*8]
        0xFF, 0xE2, // jmp rdx
    ];

    // h0 (op=0x01): PushImm4->8 using `push rbx; sub dword [rsp], eax; pop rbx`
    // (must preserve upper 32 bits of RBX = 0x1_0000_0000!).
    let h_push4 = 0x10100;
    let mut push4 = vec![
        0x8B, 0x06, // mov eax, [rsi]
        0x29, 0xD8, // sub eax, ebx
        0x48, 0x83, 0xC6, 0x04, // add rsi, 4
        0x53, // push rbx
        0x29, 0x04, 0x24, // sub dword ptr [rsp], eax
        0x5B, // pop rbx
        0x48, 0x83, 0xED, 0x08, // sub rbp, 8
        0x48, 0x89, 0x45, 0x00, // mov [rbp], rax
    ];
    emit_jmp_rel32(&mut push4, h_push4, TAIL_VA);

    // h1 (op=0x02): PushImm8->8 using full 64-bit `add rax, rbx; add rbx, rax`
    // (immediately sensitive to any corrupted upper 32 bits in RBX!).
    let h_push8 = 0x10200;
    let mut push8 = vec![
        0x48, 0x8B, 0x06, // mov rax, [rsi]
        0x48, 0x01, 0xD8, // add rax, rbx
        0x48, 0x83, 0xC6, 0x08, // add rsi, 8
        0x48, 0x01, 0xC3, // add rbx, rax
        0x48, 0x83, 0xED, 0x08, // sub rbp, 8
        0x48, 0x89, 0x45, 0x00, // mov [rbp], rax
    ];
    emit_jmp_rel32(&mut push8, h_push8, TAIL_VA);

    // h2 (op=0x03): StoreReg8 with encrypted index (`xor al, bl; xor bl, al`)
    let h_sreg8 = 0x10300;
    let mut sreg8 = vec![
        0x0F, 0xB6, 0x06, // movzx eax, byte ptr [rsi]
        0x30, 0xD8, // xor al, bl
        0x48, 0xFF, 0xC6, // inc rsi
        0x30, 0xC3, // xor bl, al
        0x48, 0x8B, 0x55, 0x00, // mov rdx, [rbp]
        0x48, 0x83, 0xC5, 0x08, // add rbp, 8
        0x48, 0x89, 0x14, 0x38, // mov [rax + rdi], rdx
    ];
    emit_jmp_rel32(&mut sreg8, h_sreg8, TAIL_VA);

    // h3 (op=0x04): Exit
    let h_exit = 0x10400;
    let exit_code = vec![0xC3];

    // Entry stub: movabs rsi, BYTECODE_VA; mov rbx, rsi; jmp TAIL_VA
    // Use upper 32 bits = 0x1_0000_0000? Keep mapped BYTECODE_VA, then add upper tag
    // via a high key register value `movabs rbx, 0x0000_0001_0001_3000`.
    let key_init: u64 = 0x0000_0001_0000_0000 | BYTECODE_VA;
    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&BYTECODE_VA.to_le_bytes());
    entry_code.extend_from_slice(&[0x48, 0xBB]);
    entry_code.extend_from_slice(&key_init.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    // Encode bytecode stream: PushImm4(0x11223344), PushImm8(0x01020304_05060708), StoreReg8(0x48), Exit
    let mut bc = Vec::new();
    let mut k = key_init;
    let want_imm4 = 0x1122_3344u32;
    let want_imm8 = 0x0102_0304_0506_0708u64;
    let want_reg = 0x48u8;

    let raw_op = enc_op(0x01, k as u8);
    assert_eq!(dec_op(raw_op, k as u8), 0x01);
    bc.push(raw_op);
    k = (k & !0xFF) | u64::from((k as u8).wrapping_add(0x01));
    let raw_imm4 = want_imm4.wrapping_add(k as u32);
    bc.extend_from_slice(&raw_imm4.to_le_bytes());
    // `sub dword [rsp], eax; pop rbx` preserves upper 32 bits of `k`.
    k = (k & !0xFFFF_FFFF) | u64::from((k as u32).wrapping_sub(want_imm4));

    let raw_op = enc_op(0x02, k as u8);
    bc.push(raw_op);
    k = (k & !0xFF) | u64::from((k as u8).wrapping_add(0x02));
    let raw_imm8 = want_imm8.wrapping_sub(k);
    bc.extend_from_slice(&raw_imm8.to_le_bytes());
    k = k.wrapping_add(want_imm8);

    let raw_op = enc_op(0x03, k as u8);
    bc.push(raw_op);
    k = (k & !0xFF) | u64::from((k as u8).wrapping_add(0x03));
    let raw_reg = want_reg ^ (k as u8);
    bc.push(raw_reg);
    k = (k & !0xFF) | u64::from((k as u8) ^ want_reg);

    let raw_op = enc_op(0x04, k as u8);
    bc.push(raw_op);

    let mut entries = vec![h_exit; 8];
    entries[0x01] = h_push4;
    entries[0x02] = h_push8;
    entries[0x03] = h_sreg8;
    entries[0x04] = h_exit;

    let binary = build_register_vm_binary(
        &[
            (h_push4, push4),
            (h_push8, push8),
            (h_sreg8, sreg8),
            (h_exit, exit_code),
            (ENTRY_VA, entry_code),
            (BYTECODE_VA, bc),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 20,
        handler_table: BASE_VA + 0x3800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("extract opcode fetch");
    assert_eq!(fetch.byte_offset, 0);
    assert_eq!(fetch.vip_step, 1);
    assert_eq!(fetch.key_write_width, 1);
    assert!(fetch.opcode_expr.uses_key());

    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("extract vm entry");
    assert_eq!(entry.vip_start, BYTECODE_VA);
    assert_eq!(entry.key_start, key_init);

    let stream = decode_register_vm_bytecode(&binary, &analysis, &fetch, &entry, 16);
    assert_eq!(stream.stop_reason, "exit");
    assert_eq!(stream.instructions.len(), 4);
    assert_eq!(stream.instructions[0].operand, Some(u64::from(want_imm4)));
    // Upper 32 bits of key survived PushImm4->8; PushImm8->8 matches exactly.
    assert_eq!(stream.instructions[1].operand, Some(want_imm8));
    assert_eq!(stream.instructions[2].operand, Some(u64::from(want_reg)));
    assert_eq!(stream.instructions[3].op, VmRegisterHandlerOp::Exit);
}

#[test]
fn opcode_fetch_detects_backward_vip_stream() {
    const TAIL_VA: u64 = 0x12000;
    // Backward fetch: mov al,[rsi-1]; sub al,bl; lea rsi,[rsi-1]; xor bl,al;
    // movzx rax,al; mov rdx,[r12+rax*8]; jmp rdx
    let tail_code = [
        0x8A, 0x46, 0xFF, // mov al, [rsi - 1]
        0x28, 0xD8, // sub al, bl
        0x48, 0x8D, 0x76, 0xFF, // lea rsi, [rsi - 1]
        0x30, 0xC3, // xor bl, al
        0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
        0x49, 0x8B, 0x14, 0xC4, // mov rdx, [r12 + rax*8]
        0xFF, 0xE2, // jmp rdx
    ];
    let h_exit = 0x10100;
    let binary = build_register_vm_binary(&[(h_exit, vec![0xC3])], TAIL_VA, &tail_code);
    let analysis = VmRegisterAnalysis {
        layout: VmHandlerLayout {
            dispatcher_site: TAIL_VA + 15,
            handler_table: 0x13000,
            handler_entries: vec![h_exit],
            pointer_size: 8,
        },
        registers: VmRegisterLayout::default(),
        unique_handlers: vec![],
        classified_count: 0,
        unresolved_count: 0,
        shared_tails: vec![TAIL_VA],
        limitations: vec![],
    };
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("backward opcode fetch");
    assert_eq!(fetch.byte_offset, -1);
    assert_eq!(fetch.vip_step, -1);
    assert_eq!(fetch.key_write_width, 1);
    assert!(fetch.opcode_expr.uses_key());
}

#[test]
fn trace_register_vm_cfg_resolves_branchless_select_and_lowers_pcode() {
    const BASE_VA: u64 = 0x10000;
    const ENTRY_VA: u64 = 0x10800;
    const TAIL_VA: u64 = 0x12000;
    const BLOCK0_VA: u64 = 0x13000;
    const BLOCK_A_VA: u64 = 0x13100;
    const BLOCK_B_VA: u64 = 0x13200;
    const MASK: u32 = 0x55AA_3311;

    let enc_op = |op: u8, bl: u8| op ^ bl;
    // Simple rolling fetch: mov al,[rsi]; xor al,bl; lea rsi,[rsi+1]; add bl,al;
    // movzx rax,al; mov rdx,[r12+rax*8]; jmp rdx
    let tail_code = [
        0x8A, 0x06, // mov al, [rsi]
        0x30, 0xD8, // xor al, bl
        0x48, 0x8D, 0x76, 0x01, // lea rsi, [rsi + 1]
        0x00, 0xC3, // add bl, al
        0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
        0x49, 0x8B, 0x14, 0xC4, // mov rdx, [r12 + rax*8]
        0xFF, 0xE2, // jmp rdx
    ];

    // h1: PushImm4->8 unencrypted (mov eax,[rsi]; add rsi,4; sub rbp,8; mov [rbp],rax)
    let h_push4_8 = 0x10100;
    let mut push4_8 = vec![
        0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push4_8, h_push4_8, TAIL_VA);

    // h2: Xor4 (without flags): mov eax,[rbp]; xor [rbp+4],eax; add rbp,4
    let h_xor4 = 0x10200;
    let mut xor4 = vec![
        0x8B, 0x45, 0x00, // mov eax, [rbp]
        0x31, 0x45, 0x04, // xor [rbp + 4], eax
        0x48, 0x83, 0xC5, 0x04, // add rbp, 4
    ];
    emit_jmp_rel32(&mut xor4, h_xor4, TAIL_VA);

    // h3: PushVsp8
    let h_push_vsp = 0x10300;
    let mut push_vsp = vec![
        0x48, 0x89, 0xE8, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push_vsp, h_push_vsp, TAIL_VA);

    // h4: Add8 (no flags): mov rax,[rbp]; add [rbp+8],rax; add rbp,8
    let h_add8 = 0x10400;
    let mut add8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut add8, h_add8, TAIL_VA);

    // h5: Read8
    let h_read8 = 0x10500;
    let mut read8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut read8, h_read8, TAIL_VA);

    // h6: PushImm4->4 unencrypted
    let h_push4_4 = 0x10600;
    let mut push4_4 = vec![
        0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x04, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push4_4, h_push4_4, TAIL_VA);

    // h7: StoreReg4 (unencrypted offset): movzx eax,byte [rsi]; inc rsi; mov edx,[rbp]; add rbp,4; mov [rax+rdi],edx
    let h_sreg4 = 0x10700;
    let mut sreg4 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x04, 0x89, 0x14,
        0x38,
    ];
    emit_jmp_rel32(&mut sreg4, h_sreg4, TAIL_VA);

    // h8: LoadReg8 (unencrypted offset): movzx eax,byte [rsi]; inc rsi; mov rdx,[rax+rdi]; sub rbp,8; mov [rbp],rdx
    let h_lreg8 = 0x10880;
    let mut lreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x14, 0x38, 0x48, 0x83, 0xED, 0x08, 0x48,
        0x89, 0x55, 0x00,
    ];
    emit_jmp_rel32(&mut lreg8, h_lreg8, TAIL_VA);

    // h9: And8 (no flags): mov rax,[rbp]; and [rbp+8],rax; add rbp,8
    let h_and8 = 0x10900;
    let mut and8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x21, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut and8, h_and8, TAIL_VA);

    // h10: Jump: mov esi,dword [rbp]; add rbp,8; movabs rax,BASE_VA; add rsi,rax; mov rbx,rsi; jmp TAIL_VA
    let h_jump = 0x10A00;
    let mut jump = vec![0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48, 0xB8];
    jump.extend_from_slice(&BASE_VA.to_le_bytes());
    jump.extend_from_slice(&[0x48, 0x01, 0xC6, 0x48, 0x89, 0xF3]);
    emit_jmp_rel32(&mut jump, h_jump, TAIL_VA);

    // h11: Exit; mov rsp, rbp; add rsp, 16 (the two unused offsets); ret
    let h_exit = 0x10B00;
    let exit_code = vec![0x48, 0x89, 0xEC, 0x48, 0x83, 0xC4, 0x10, 0xC3];

    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&BLOCK0_VA.to_le_bytes());
    entry_code.extend_from_slice(&[0x48, 0x89, 0xF3]);
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    // Encode block 0:
    //   PushImm4->8 (off_b ^ MASK)   ; stack[-8]  = off_b ^ MASK
    //   PushImm4->8 (off_a ^ MASK)   ; stack[-16] = off_a ^ MASK
    //   PushVsp8                     ; stack[-24] = -16
    //   LoadReg8(0x00)               ; cond leaf
    //   PushImm4->8(8)               ; mask 0x8
    //   And8                         ; (vreg[0] & 8) -> 0 or 8!
    //   Add8                         ; -16 + (0 or 8)
    //   Read8                        ; Select(cond, off_a ^ MASK, off_b ^ MASK)
    //   PushImm4->4(MASK)
    //   Xor4                         ; Select(cond, off_a, off_b) in low4, 0 in high4!
    //   Jump                         ; resets key to target VIP!
    let mut bc0 = Vec::new();
    let mut k = BLOCK0_VA as u8;
    let emit_op = |bc: &mut Vec<u8>, k: &mut u8, op: u8| {
        bc.push(enc_op(op, *k));
        *k = k.wrapping_add(op);
    };
    let off_a = (BLOCK_A_VA - BASE_VA) as u32;
    let off_b = (BLOCK_B_VA - BASE_VA) as u32;
    emit_op(&mut bc0, &mut k, 1);
    bc0.extend_from_slice(&(off_b ^ MASK).to_le_bytes());
    emit_op(&mut bc0, &mut k, 1);
    bc0.extend_from_slice(&(off_a ^ MASK).to_le_bytes());
    emit_op(&mut bc0, &mut k, 3);
    emit_op(&mut bc0, &mut k, 8);
    bc0.push(0x00);
    emit_op(&mut bc0, &mut k, 1);
    bc0.extend_from_slice(&8u32.to_le_bytes());
    emit_op(&mut bc0, &mut k, 9);
    emit_op(&mut bc0, &mut k, 4);
    emit_op(&mut bc0, &mut k, 5);
    emit_op(&mut bc0, &mut k, 6);
    bc0.extend_from_slice(&MASK.to_le_bytes());
    emit_op(&mut bc0, &mut k, 2);
    emit_op(&mut bc0, &mut k, 10);

    // Block A and Block B each encode a single Exit using their own reset VIP key!
    let bc_a = vec![enc_op(11, BLOCK_A_VA as u8)];
    let bc_b = vec![enc_op(11, BLOCK_B_VA as u8)];

    let mut entries = vec![h_exit; 12];
    entries[1] = h_push4_8;
    entries[2] = h_xor4;
    entries[3] = h_push_vsp;
    entries[4] = h_add8;
    entries[5] = h_read8;
    entries[6] = h_push4_4;
    entries[7] = h_sreg4;
    entries[8] = h_lreg8;
    entries[9] = h_and8;
    entries[10] = h_jump;
    entries[11] = h_exit;

    let binary = build_register_vm_binary(
        &[
            (h_push4_8, push4_8),
            (h_xor4, xor4),
            (h_push_vsp, push_vsp),
            (h_add8, add8),
            (h_read8, read8),
            (h_push4_4, push4_4),
            (h_sreg4, sreg4),
            (h_lreg8, lreg8),
            (h_and8, and8),
            (h_jump, jump),
            (h_exit, exit_code),
            (ENTRY_VA, entry_code),
            (BLOCK0_VA, bc0),
            (BLOCK_A_VA, bc_a),
            (BLOCK_B_VA, bc_b),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 14,
        handler_table: BASE_VA + 0x3800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("extract opcode fetch");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("extract vm entry");
    let cfg = trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 16, 64);

    assert_eq!(
        cfg.blocks.len(),
        3,
        "expected 3 blocks, got {:?}",
        cfg.blocks
    );
    assert_eq!(cfg.blocks[0].successors, vec![BLOCK_A_VA, BLOCK_B_VA]);
    assert!(matches!(
        cfg.blocks[0].terminator,
        VmBlockTerminator::CondBranch {
            when_zero: BLOCK_A_VA,
            when_nonzero: BLOCK_B_VA,
            ..
        }
    ));
    assert_eq!(cfg.blocks[1].start_vip, BLOCK_A_VA);
    assert_eq!(cfg.blocks[1].terminator, VmBlockTerminator::Exit);
    assert_eq!(cfg.blocks[2].start_vip, BLOCK_B_VA);
    assert_eq!(cfg.blocks[2].terminator, VmBlockTerminator::Exit);

    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("valid lowered p-code");
    assert_eq!(pcode.blocks.len(), 3);
    // Block 1 (`BLOCK_A_VA`, when_zero) is the fallthrough arm, so `CBranch`
    // takes Block 2 (`BLOCK_B_VA`, when_nonzero) with `IntNotEqual`.
    assert_eq!(pcode.blocks[0].successors, vec![2, 1]);
    let b0_ops = &pcode.blocks[0].ops;
    let cmp_op = b0_ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::IntNotEqual)
        .expect("IntNotEqual for flipped CondBranch");
    assert!(
        b0_ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd),
        "expected lowered IntAnd from condition expression, got {b0_ops:?}"
    );
    let cbranch = b0_ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::CBranch)
        .expect("CBranch terminator");
    assert_eq!(cbranch.inputs[0].offset, BLOCK_B_VA);
    assert_eq!(
        cmp_op.output.as_ref().map(|v| (v.space_id, v.offset)),
        Some((cbranch.inputs[1].space_id, cbranch.inputs[1].offset)),
        "CBranch must consume the predicate derived from the condition"
    );
    assert_eq!(
        b0_ops
            .iter()
            .find(|op| op.opcode == PcodeOpcode::IntAnd)
            .and_then(|op| op.output.as_ref())
            .map(|v| (v.space_id, v.offset)),
        Some((cmp_op.inputs[0].space_id, cmp_op.inputs[0].offset)),
        "CondBranch predicate must compare the lowered condition expression, not a placeholder temp"
    );
    let nir = render_vm_nir(&binary, &pcode, "vm_branchless_cfg", ENTRY_VA)
        .expect("render lowered CFG NIR");
    assert!(!nir.trim().is_empty(), "expected non-empty NIR output");
    assert!(
        nir.contains("if (") || nir.contains("return"),
        "expected structured control flow or return in NIR:\n{nir}"
    );
}

#[test]
fn trace_register_vm_cfg_keeps_unresolvable_jump_as_dynamic() {
    const BASE_VA: u64 = 0x10000;
    const TAIL_VA: u64 = 0x12000;
    const BLOCK0_VA: u64 = 0x13000;
    const ENTRY_VA: u64 = 0x10800;

    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    let h_jump = 0x10100;
    let mut jump = vec![0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    emit_jmp_rel32(&mut jump, h_jump, TAIL_VA);
    let h_noop = 0x10200;
    let mut noop = vec![0x48, 0x83, 0xC5, 0x08];
    emit_jmp_rel32(&mut noop, h_noop, TAIL_VA);
    let h_noop2 = 0x10280;
    let mut noop2 = vec![0x48, 0x83, 0xC5, 0x10];
    emit_jmp_rel32(&mut noop2, h_noop2, TAIL_VA);
    let h_exit = 0x10300;
    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&BLOCK0_VA.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    let binary = build_register_vm_binary(
        &[
            (h_jump, jump),
            (h_noop, noop),
            (h_noop2, noop2),
            (h_exit, vec![0xC3]),
            (ENTRY_VA, entry_code),
            (BLOCK0_VA, vec![0x00]),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 10,
        handler_table: BASE_VA + 0x3800,
        handler_entries: vec![h_jump, h_noop, h_noop2, h_exit],
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("extract opcode fetch");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("extract vm entry");
    let cfg = trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 8, 16);
    assert_eq!(cfg.blocks.len(), 1);
    assert!(cfg.blocks[0].successors.is_empty());
    assert!(matches!(
        cfg.blocks[0].terminator,
        VmBlockTerminator::DynamicJump { .. }
    ));
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower dynamic jump");
    let bind = pcode.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::BranchInd)
        .expect("BranchInd terminator");
    // EntryStack slot base (0x20_0000) is lower than temp base (0x40_0000);
    // confirms DynamicJump lowered its target_expr rather than a dummy temp.
    assert!(
        (0x20_0000..0x30_0000).contains(&bind.inputs[0].offset),
        "expected lowered target expression input, got {:?}",
        bind.inputs[0]
    );
}

#[test]
fn lower_lifted_cfg_emits_vreg_store_call_and_select_ops() {
    let cfg = VmLiftedCfg {
        entry: VmEntryState {
            entry_stub: 0x1000,
            vip_start: 0x2000,
            key_start: 0x2000,
            table_base: None,
            fetch_tail: None,
            blocks_traced: 1,
            ops_inspected: 0,
            entry_registers: vec![],
            return_slot: None,
        },
        blocks: vec![VmLiftedBlock {
            start_vip: 0x2000,
            key_start: 0x2000,
            instruction_count: 4,
            vsp_delta: 0,
            entry_vsp_offset: None,
            vreg_writes: vec![VmVregEffect {
                offset: 0x10,
                size: 8,
                value: StackSym::Select {
                    cond: Box::new(StackSym::EntryVreg { offset: 0, size: 4 }),
                    when_zero: Box::new(StackSym::Const { value: 11 }),
                    when_nonzero: Box::new(StackSym::Const { value: 22 }),
                },
            }],
            exit_writes: vec![],
            mem_writes: vec![VmMemEffect {
                address: StackSym::Bin {
                    op: StackBinOp::Add,
                    width: 8,
                    lhs: Box::new(StackSym::EntryVreg {
                        offset: 0x18,
                        size: 8,
                    }),
                    rhs: Box::new(StackSym::Const { value: 8 }),
                },
                size: 4,
                value: StackSym::Slice {
                    byte_offset: 0,
                    width: 4,
                    inner: Box::new(StackSym::EntryStack { offset: 0, size: 8 }),
                },
            }],
            calls: vec![
                StackSym::Const { value: 0x4000 },
                StackSym::Mem {
                    addr: Box::new(StackSym::EntryVreg {
                        offset: 0x20,
                        size: 8,
                    }),
                    size: 8,
                },
            ],
            terminator: VmBlockTerminator::Exit,
            successors: vec![],
        }],
        limitations: vec![],
    };
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower synthetic cfg");
    let ops = &pcode.blocks[0].ops;
    let opcodes: Vec<PcodeOpcode> = ops.iter().map(|op| op.opcode.clone()).collect();
    for expected in [
        PcodeOpcode::IntEqual,
        PcodeOpcode::IntZExt,
        PcodeOpcode::IntSub,
        PcodeOpcode::IntNegate,
        PcodeOpcode::IntAnd,
        PcodeOpcode::IntOr,
        PcodeOpcode::Copy,
        PcodeOpcode::IntAdd,
        PcodeOpcode::SubPiece,
        PcodeOpcode::Store,
        PcodeOpcode::Call,
        PcodeOpcode::Load,
        PcodeOpcode::CallInd,
        PcodeOpcode::Return,
    ] {
        assert!(
            opcodes.contains(&expected),
            "missing expected opcode {expected:?} in {opcodes:?}"
        );
    }
    let direct_call = ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Call)
        .unwrap();
    assert_eq!(direct_call.inputs[0].offset, 0x4000);
    let select_eq = ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::IntEqual)
        .unwrap();
    assert_eq!(
        select_eq.inputs[0].size, select_eq.inputs[1].size,
        "IntEqual operand widths must match after coercion"
    );
    let binary = synthetic_vm(&[RETURN]);
    let nir =
        render_vm_nir(&binary, &pcode, "vm_effects", 0x2000).expect("render synthetic effects");
    assert!(!nir.trim().is_empty(), "expected non-empty NIR output");
}

#[test]
fn exit_handler_maps_native_registers_and_flags_def_use_propagates_to_condbranch() {
    const BASE_VA: u64 = 0x10000;
    const ENTRY_VA: u64 = 0x10800;
    const TAIL_VA: u64 = 0x12000;
    const BLOCK0_VA: u64 = 0x13000;
    const BLOCK_NZ_VA: u64 = 0x13100;
    const BLOCK_Z_VA: u64 = 0x13200;

    // Fetch tail: mov al,[rsi]; lea rsi,[rsi+1]; movzx rax,al; mov rdx,[r12+rax*8]; jmp rdx
    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    // h1: PushImm4->8 unencrypted
    let h_push4_8 = 0x10100;
    let mut push4_8 = vec![
        0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push4_8, h_push4_8, TAIL_VA);
    // h2: And8 WITH pushfq (produces FlagsOf(And, 8, res, lhs, rhs))
    let h_and8_f = 0x10200;
    let mut and8_f = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x21, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08, 0x9C, 0x8F, 0x45,
        0xF8, 0x48, 0x83, 0xED, 0x08,
    ];
    emit_jmp_rel32(&mut and8_f, h_and8_f, TAIL_VA);
    // h3: And8 without flags
    let h_and8 = 0x10300;
    let mut and8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x21, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut and8, h_and8, TAIL_VA);
    // h4: Shr8 (without flags)
    let h_shr8 = 0x10400;
    let mut shr8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x66, 0x8B, 0x4D, 0x08, 0x48, 0xD3, 0xE8, 0x48, 0x89, 0x45, 0x02,
        0x48, 0x83, 0xC5, 0x02,
    ];
    emit_jmp_rel32(&mut shr8, h_shr8, TAIL_VA);
    // h5: PushImm2->2 unencrypted
    let h_push2_2 = 0x10500;
    let mut push2_2 = vec![
        0x66, 0x8B, 0x06, 0x48, 0x83, 0xC6, 0x02, 0x48, 0x83, 0xED, 0x02, 0x66, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push2_2, h_push2_2, TAIL_VA);
    // h6: PushVsp8
    let h_push_vsp = 0x10600;
    let mut push_vsp = vec![
        0x48, 0x89, 0xE8, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push_vsp, h_push_vsp, TAIL_VA);
    // h7: Add8 (no flags)
    let h_add8 = 0x10700;
    let mut add8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut add8, h_add8, TAIL_VA);
    // h8: Read8
    let h_read8 = 0x10880;
    let mut read8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut read8, h_read8, TAIL_VA);
    // h9: LoadReg8 (unencrypted)
    let h_lreg8 = 0x10900;
    let mut lreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x14, 0x38, 0x48, 0x83, 0xED, 0x08, 0x48,
        0x89, 0x55, 0x00,
    ];
    emit_jmp_rel32(&mut lreg8, h_lreg8, TAIL_VA);
    // h10: StoreReg8 (unencrypted)
    let h_sreg8 = 0x10980;
    let mut sreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48,
        0x89, 0x14, 0x38,
    ];
    emit_jmp_rel32(&mut sreg8, h_sreg8, TAIL_VA);
    // h11: Jump (pop 8-byte VIP)
    let h_jump = 0x10A00;
    let mut jump = vec![0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    emit_jmp_rel32(&mut jump, h_jump, TAIL_VA);
    // h12: Exit with dead pop rcx overwritten by real pop rcx; pop rax; ret
    let h_exit = 0x10A80;
    let exit_code = vec![
        0x48, 0x89, 0xEC, // mov rsp, rbp
        0x59, // pop rcx (+0x00, overwritten below)
        0x58, // pop rax (+0x08 -> RAX)
        0x59, // pop rcx (+0x10 -> RCX)
        0x48, 0x83, 0xC4, 0x10, // add rsp, 16 (the two unused targets)
        0xC3, // ret
    ];
    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&BLOCK0_VA.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    // Block 0:
    //   slot[+8] = BLOCK_Z_VA (when ZF=1 => delta=8!)
    //   slot[+0] = BLOCK_NZ_VA (when ZF=0 => delta=0!)
    //   flags = FlagsOf(And8, vreg[0] & 0x100)
    //   delta = (flags & 0x40) >> 3  (0 when res!=0, 8 when res==0!)
    //   Jump *(vsp + delta)
    let mut bc0 = Vec::new();
    bc0.push(1);
    bc0.extend_from_slice(&(BLOCK_Z_VA as u32).to_le_bytes());
    bc0.push(1);
    bc0.extend_from_slice(&(BLOCK_NZ_VA as u32).to_le_bytes());
    bc0.push(6); // PushVsp8 (base = -16)
    bc0.push(10);
    bc0.push(0x08); // StoreReg8(0x08) -> save base
    bc0.push(1);
    bc0.extend_from_slice(&0x100u32.to_le_bytes());
    bc0.push(9);
    bc0.push(0x00); // LoadReg8(0x00)
    bc0.push(2); // And8 + pushfq -> FlagsOf(And, 8, vreg[0] & 0x100)
    bc0.push(10);
    bc0.push(0x10); // StoreReg8(0x10) -> save flags
    bc0.push(10);
    bc0.push(0x18); // pop result
    bc0.push(5);
    bc0.extend_from_slice(&3u16.to_le_bytes()); // PushImm2(3)
    bc0.push(1);
    bc0.extend_from_slice(&0x40u32.to_le_bytes()); // PushImm4->8(0x40)
    bc0.push(9);
    bc0.push(0x10); // LoadReg8(0x10) -> flags
    bc0.push(3); // And8 -> flags & 0x40
    bc0.push(4); // Shr8 -> (flags & 0x40) >> 3
    bc0.push(9);
    bc0.push(0x08); // LoadReg8(0x08) -> base
    bc0.push(7); // Add8 -> base + delta
    bc0.push(8); // Read8 -> Select(cond, BLOCK_NZ_VA, BLOCK_Z_VA)
    bc0.push(11); // Jump

    // Block NZ returns RAX = 1; Block Z returns RAX = 2 (at Exit, RAX is at [vsp + 8]).
    let mut bc_nz = vec![1];
    bc_nz.extend_from_slice(&0u32.to_le_bytes()); // +0x10 -> RCX
    bc_nz.push(1);
    bc_nz.extend_from_slice(&1u32.to_le_bytes()); // +0x08 -> RAX
    bc_nz.push(1);
    bc_nz.extend_from_slice(&0x99u32.to_le_bytes()); // +0x00 -> dead pop rcx
    bc_nz.push(12); // Exit

    let mut bc_z = vec![1];
    bc_z.extend_from_slice(&0u32.to_le_bytes());
    bc_z.push(1);
    bc_z.extend_from_slice(&2u32.to_le_bytes());
    bc_z.push(1);
    bc_z.extend_from_slice(&0x88u32.to_le_bytes());
    bc_z.push(12);

    let mut entries = vec![h_exit; 13];
    entries[1] = h_push4_8;
    entries[2] = h_and8_f;
    entries[3] = h_and8;
    entries[4] = h_shr8;
    entries[5] = h_push2_2;
    entries[6] = h_push_vsp;
    entries[7] = h_add8;
    entries[8] = h_read8;
    entries[9] = h_lreg8;
    entries[10] = h_sreg8;
    entries[11] = h_jump;
    entries[12] = h_exit;

    let binary = build_register_vm_binary(
        &[
            (h_push4_8, push4_8),
            (h_and8_f, and8_f),
            (h_and8, and8),
            (h_shr8, shr8),
            (h_push2_2, push2_2),
            (h_push_vsp, push_vsp),
            (h_add8, add8),
            (h_read8, read8),
            (h_lreg8, lreg8),
            (h_sreg8, sreg8),
            (h_jump, jump),
            (h_exit, exit_code),
            (ENTRY_VA, entry_code),
            (BLOCK0_VA, bc0),
            (BLOCK_NZ_VA, bc_nz),
            (BLOCK_Z_VA, bc_z),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 10,
        handler_table: BASE_VA + 0x3800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    let exit_handler = analysis
        .unique_handlers
        .iter()
        .find(|h| h.entry == h_exit)
        .expect("exit handler");
    assert_eq!(exit_handler.op, Some(VmRegisterHandlerOp::Exit));
    // Dead pop rcx at +0x00 must be ignored; real RAX=+0x08 and RCX=+0x10 kept.
    let mapped: Vec<(&str, i64)> = exit_handler
        .exit_registers
        .iter()
        .map(|s| (s.register.as_str(), s.stack_offset))
        .collect();
    assert_eq!(mapped, vec![("RAX", 0x08), ("RCX", 0x10)]);

    let fetch = extract_opcode_fetch(&binary, &analysis).expect("extract opcode fetch");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("extract vm entry");
    let cfg = trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 16, 64);
    assert_eq!(cfg.blocks.len(), 3);
    match &cfg.blocks[0].terminator {
        VmBlockTerminator::CondBranch {
            cond,
            when_zero,
            when_nonzero,
        } => {
            // `delta == 0` means ZF == 0 => BLOCK_NZ_VA; `delta == 8` means ZF == 1 => BLOCK_Z_VA.
            assert_eq!(*when_zero, BLOCK_NZ_VA);
            assert_eq!(*when_nonzero, BLOCK_Z_VA);
            assert!(
                matches!(
                    cond,
                    StackSym::Bin { op: StackBinOp::Shr, lhs, .. }
                        if matches!(
                            lhs.as_ref(),
                            StackSym::Bin { op: StackBinOp::And, lhs: a, rhs: b, .. }
                                if matches!(a.as_ref(), StackSym::FlagsOf { op: StackBinOp::And, .. })
                                    || matches!(b.as_ref(), StackSym::FlagsOf { op: StackBinOp::And, .. })
                        )
                ),
                "expected FlagsOf def-use in CondBranch condition, got {cond:?}"
            );
        }
        other => panic!("expected CondBranch, got {other:?}"),
    }
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower cfg");
    let nir = render_vm_nir(&binary, &pcode, "vm_exit_flags", ENTRY_VA).expect("render NIR");
    // Because Exit writes observable RAX (1 vs 2) and FlagsOf lowers to a real
    // `((vreg[0] & 0x100) == 0)` check, NIR must preserve both return values!
    assert!(
        nir.contains("return 1") && nir.contains("return 2"),
        "expected distinct mapped RAX returns in NIR:\n{nir}"
    );
}

#[test]
fn cross_block_vm_stack_and_vreg_propagation_reaches_exit() {
    const BASE_VA: u64 = 0x10000;
    const ENTRY_VA: u64 = 0x10800;
    const TAIL_VA: u64 = 0x12000;
    const BLOCK0_VA: u64 = 0x13000;
    const BLOCK1_VA: u64 = 0x13100;

    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    let h_push4_8 = 0x10100;
    let mut push4_8 = vec![
        0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push4_8, h_push4_8, TAIL_VA);
    let h_add8 = 0x10200;
    let mut add8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut add8, h_add8, TAIL_VA);
    let h_lreg8 = 0x10300;
    let mut lreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x14, 0x38, 0x48, 0x83, 0xED, 0x08, 0x48,
        0x89, 0x55, 0x00,
    ];
    emit_jmp_rel32(&mut lreg8, h_lreg8, TAIL_VA);
    let h_sreg8 = 0x10400;
    let mut sreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48,
        0x89, 0x14, 0x38,
    ];
    emit_jmp_rel32(&mut sreg8, h_sreg8, TAIL_VA);
    let h_jump = 0x10500;
    let mut jump = vec![0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    emit_jmp_rel32(&mut jump, h_jump, TAIL_VA);
    let h_exit = 0x10600;
    let exit_code = vec![0x48, 0x89, 0xEC, 0x58, 0xC3]; // mov rsp, rbp; pop rax; ret

    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&BLOCK0_VA.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    // Block 0: vreg[0x08] = 0x10; push 0x42 (left on VM stack); Jump BLOCK1_VA.
    let mut bc0 = vec![1];
    bc0.extend_from_slice(&0x10u32.to_le_bytes());
    bc0.push(4);
    bc0.push(0x08);
    bc0.push(1);
    bc0.extend_from_slice(&0x42u32.to_le_bytes());
    bc0.push(1);
    bc0.extend_from_slice(&(BLOCK1_VA as u32).to_le_bytes());
    bc0.push(5);

    // Block 1: load vreg[0x08] (0x10), add top of incoming stack (0x42), Exit -> RAX = 0x52.
    let bc1 = vec![3, 0x08, 2, 6];

    let mut entries = vec![h_exit; 7];
    entries[1] = h_push4_8;
    entries[2] = h_add8;
    entries[3] = h_lreg8;
    entries[4] = h_sreg8;
    entries[5] = h_jump;
    entries[6] = h_exit;

    let binary = build_register_vm_binary(
        &[
            (h_push4_8, push4_8),
            (h_add8, add8),
            (h_lreg8, lreg8),
            (h_sreg8, sreg8),
            (h_jump, jump),
            (h_exit, exit_code),
            (ENTRY_VA, entry_code),
            (BLOCK0_VA, bc0),
            (BLOCK1_VA, bc1),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 10,
        handler_table: BASE_VA + 0x3800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("extract opcode fetch");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("extract vm entry");
    let cfg = trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 16, 64);
    assert_eq!(cfg.blocks.len(), 2);
    let rax = cfg.blocks[1]
        .exit_writes
        .iter()
        .find(|w| w.register == "RAX")
        .expect("RAX exit write");
    assert_eq!(rax.value, StackSym::Const { value: 0x52 });
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower cfg");
    let nir = render_vm_nir(&binary, &pcode, "vm_cross_block", ENTRY_VA).expect("render NIR");
    assert!(
        nir.contains("0x52") || nir.contains("82"),
        "expected propagated constant return 0x52 in NIR:\n{nir}"
    );
}

#[test]
fn discover_threaded_dispatch_traces_entry_hops_and_counts_indirect_jumps() {
    const BASE_VA: u64 = 0x10000;
    let mut data = vec![0x90u8; 0x14000];
    // `.text` entry at BASE_VA jumps directly into `.PGM` at BASE_VA + 0x2000.
    let mut entry = Vec::new();
    emit_jmp_rel32(&mut entry, BASE_VA, BASE_VA + 0x2000);
    data[..entry.len()].copy_from_slice(&entry);
    // `.PGM` contains a second hop + `jmp rdx` / `jmp [rbp+0x8]` sites.
    let mut hop2 = Vec::new();
    emit_jmp_rel32(&mut hop2, BASE_VA + 0x2000, BASE_VA + 0x2100);
    data[0x2000..0x2000 + hop2.len()].copy_from_slice(&hop2);
    data[0x2100..0x2105].copy_from_slice(&[0x48, 0x03, 0xD5, 0xFF, 0xE2]); // add rdx, rbp; jmp rdx
    data[0x2110..0x2113].copy_from_slice(&[0xFF, 0x65, 0x08]); // jmp [rbp+8]
    data[0x2120..0x2123].copy_from_slice(&[0xFF, 0x24, 0xC5]); // SIB*8 placeholder
    data[0x2130..0x2135].copy_from_slice(&[0x49, 0x03, 0xF2, 0xFF, 0xE6]); // add rsi, r10; jmp rsi
    data[0x2140..0x2145].copy_from_slice(&[0x49, 0x03, 0xE8, 0xFF, 0xE5]); // add rbp, r8; jmp rbp

    let architecture = ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "x86-64".to_string(),
    };
    let mut binary =
        LoadedBinaryBuilder::new("synthetic-threaded".to_string(), DataBuffer::Heap(data))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE_VA)
            .entry_point(BASE_VA)
            .architecture(architecture)
            .arch_spec("x86:LE:64:default")
            .add_sections([
                section(".text", BASE_VA, 0, 0x1000, true, false),
                section(".PGM", BASE_VA + 0x2000, 0x2000, 0x12000, true, false),
            ])
            .build()
            .expect("build threaded image");
    binary.vm_protection = Some(
        VmRecognitionReport {
            schema_version: 1,
            verdict: VmRecognitionVerdict::Suspected,
            family: None,
            signals: vec![],
            virtualized_ranges: vec![],
            virtualized_entry_point: None,
            virtualized_functions: vec![],
            handler_patterns: vec![],
            limitations: vec![],
        }
        .into(),
    );
    let report = discover_threaded_dispatch(&binary, 8).expect("threaded report");
    assert!(report.entry_reached_dispatch_section);
    assert_eq!(report.dispatch_section.as_deref(), Some(".PGM"));
    assert_eq!(report.entry_chain.len(), 2);
    assert_eq!(report.entry_chain[0].to, BASE_VA + 0x2000);
    assert_eq!(report.entry_chain[1].to, BASE_VA + 0x2100);
    assert_eq!(report.counts.jmp_reg, 3);
    assert_eq!(report.counts.jmp_mem_disp, 1);
    assert_eq!(report.counts.jmp_sib_scale8, 1);
    assert_eq!(report.counts.total_sites, 5);
    assert_eq!(report.add_jmp_count, 3);
    assert!(report.has_relative_threaded_dispatch);
    let pairs: Vec<(&str, &str)> = report
        .add_jmp_sites
        .iter()
        .map(|s| (s.target_reg.as_str(), s.delta_reg.as_str()))
        .collect();
    assert_eq!(pairs, vec![("RDX", "RBP"), ("RSI", "R10"), ("RBP", "R8")]);
}

#[test]
fn vm_entry_records_pushed_register_origins_for_block0_lowering() {
    const BASE_VA: u64 = 0x10000;
    const ENTRY_VA: u64 = 0x10800;
    const TAIL_VA: u64 = 0x12000;
    const BLOCK0_VA: u64 = 0x13000;

    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    let h_exit = 0x10100;
    // Entry pushes RCX (+0x08), RDX (+0x00), sets RBP=RSP, loads VIP=BLOCK0_VA, jumps to tail.
    let mut entry_code = vec![
        0x51, // push rcx
        0x52, // push rdx
        0x48, 0x89, 0xE5, // mov rbp, rsp
        0x48, 0xBE, // movabs rsi, BLOCK0_VA
    ];
    entry_code.extend_from_slice(&BLOCK0_VA.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    let binary = build_register_vm_binary(
        &[
            (h_exit, vec![0xC3]),
            (ENTRY_VA, entry_code),
            (BLOCK0_VA, vec![0x00]),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 10,
        handler_table: BASE_VA + 0x3800,
        handler_entries: vec![h_exit],
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("analysis");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("entry");
    let mapped: Vec<(&str, i64)> = entry
        .entry_registers
        .iter()
        .map(|s| (s.register.as_str(), s.stack_offset))
        .collect();
    assert_eq!(mapped, vec![("RDX", 0x00), ("RCX", 0x08)]);

    // Verify post-entry block with `entry_vsp_offset = Some(-8)` maps
    // `EntryStack { offset: 8 }` to `offset + (-8) = 0` (`RDX`).
    let rdx_slot = &entry.entry_registers[0];
    let cfg = VmLiftedCfg {
        entry: entry.clone(),
        blocks: vec![
            VmLiftedBlock {
                start_vip: BLOCK0_VA,
                key_start: BLOCK0_VA,
                instruction_count: 1,
                vsp_delta: -8,
                entry_vsp_offset: Some(0),
                vreg_writes: vec![],
                exit_writes: vec![],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Jump {
                    target: BLOCK0_VA + 0x10,
                },
                successors: vec![BLOCK0_VA + 0x10],
            },
            VmLiftedBlock {
                start_vip: BLOCK0_VA + 0x10,
                key_start: BLOCK0_VA + 0x10,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: Some(-8),
                vreg_writes: vec![],
                exit_writes: vec![VmExitRegEffect {
                    register: "RAX".to_string(),
                    space_id: rdx_slot.space_id,
                    offset: rdx_slot.offset,
                    size: 8,
                    value: StackSym::EntryStack { offset: 8, size: 8 },
                }],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            },
        ],
        limitations: vec![],
    };
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower shifted block");
    let copy_op = pcode.blocks[1]
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Copy)
        .expect("exit Copy");
    assert_eq!(copy_op.inputs[0].space_id, rdx_slot.space_id);
    assert_eq!(copy_op.inputs[0].offset, rdx_slot.offset);
}

#[test]
fn flags_lowering_covers_pf_af_and_shift_cf_of_and_inserts_condbranch_trampoline() {
    let entry = VmEntryState {
        entry_stub: 0x1000,
        vip_start: 0x2000,
        key_start: 0x2000,
        table_base: None,
        fetch_tail: None,
        blocks_traced: 1,
        ops_inspected: 0,
        entry_registers: vec![],
        return_slot: None,
    };
    let lhs = StackSym::EntryVreg { offset: 0, size: 8 };
    let rhs = StackSym::EntryVreg { offset: 8, size: 8 };
    let add_res = StackSym::Bin {
        op: StackBinOp::Add,
        width: 8,
        lhs: Box::new(lhs.clone()),
        rhs: Box::new(rhs.clone()),
    };
    let shl_res = StackSym::Bin {
        op: StackBinOp::Shl,
        width: 8,
        lhs: Box::new(lhs.clone()),
        rhs: Box::new(StackSym::Const { value: 1 }),
    };
    let cfg = VmLiftedCfg {
        entry,
        blocks: vec![
            VmLiftedBlock {
                start_vip: 0x2000,
                key_start: 0x2000,
                instruction_count: 2,
                vsp_delta: 0,
                entry_vsp_offset: Some(0),
                vreg_writes: vec![
                    VmVregEffect {
                        offset: 0x10,
                        size: 8,
                        value: StackSym::FlagsOf {
                            op: StackBinOp::Add,
                            width: 8,
                            result: Box::new(add_res.clone()),
                            lhs: Box::new(lhs.clone()),
                            rhs: Box::new(rhs.clone()),
                        },
                    },
                    VmVregEffect {
                        offset: 0x18,
                        size: 8,
                        value: StackSym::FlagsOf {
                            op: StackBinOp::Shl,
                            width: 8,
                            result: Box::new(shl_res),
                            lhs: Box::new(lhs),
                            rhs: Box::new(StackSym::Const { value: 1 }),
                        },
                    },
                ],
                exit_writes: vec![],
                mem_writes: vec![],
                calls: vec![],
                // Neither 0x2200 nor 0x2300 equals blocks[1] (0x2100), so a
                // trampoline must be inserted directly after block 0.
                terminator: VmBlockTerminator::CondBranch {
                    cond: StackSym::Bin {
                        op: StackBinOp::And,
                        width: 8,
                        lhs: Box::new(StackSym::FlagsOf {
                            op: StackBinOp::Add,
                            width: 8,
                            result: Box::new(add_res),
                            lhs: Box::new(StackSym::EntryVreg { offset: 0, size: 8 }),
                            rhs: Box::new(rhs),
                        }),
                        rhs: Box::new(StackSym::Const { value: 0x04 }),
                    },
                    when_zero: 0x2200,
                    when_nonzero: 0x2300,
                },
                successors: vec![0x2200, 0x2300],
            },
            VmLiftedBlock {
                start_vip: 0x2100,
                key_start: 0x2100,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: None,
                vreg_writes: vec![],
                exit_writes: vec![],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            },
            VmLiftedBlock {
                start_vip: 0x2200,
                key_start: 0x2200,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: None,
                vreg_writes: vec![],
                exit_writes: vec![],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            },
            VmLiftedBlock {
                start_vip: 0x2300,
                key_start: 0x2300,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: None,
                vreg_writes: vec![],
                exit_writes: vec![],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            },
        ],
        limitations: vec![],
    };
    let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower flags and trampoline");
    // Original 4 blocks + 1 inserted trampoline at index 1.
    assert_eq!(pcode.blocks.len(), 5);
    assert_eq!(pcode.blocks[0].successors, vec![3, 1]);
    assert_eq!(pcode.blocks[1].ops.len(), 1);
    assert_eq!(pcode.blocks[1].ops[0].opcode, PcodeOpcode::Branch);
    assert_eq!(pcode.blocks[1].ops[0].inputs[0].offset, 0x2300);
    assert_eq!(pcode.blocks[1].successors, vec![4]);
    let b0_ops: Vec<PcodeOpcode> = pcode.blocks[0]
        .ops
        .iter()
        .map(|o| o.opcode.clone())
        .collect();
    assert!(
        b0_ops.contains(&PcodeOpcode::PopCount),
        "missing PF PopCount"
    );
    assert!(
        b0_ops.contains(&PcodeOpcode::BoolAnd),
        "missing shift CF/OF BoolAnd"
    );
    assert!(
        b0_ops.contains(&PcodeOpcode::BoolXor),
        "missing shift OF BoolXor"
    );
    assert!(
        pcode.blocks[0]
            .ops
            .iter()
            .any(|o| o.opcode == PcodeOpcode::IntAnd
                && o.inputs
                    .get(1)
                    .is_some_and(|v| v.is_constant && v.constant_val == 0x10)),
        "missing AF 0x10 mask"
    );
}

#[test]
fn loop_header_fixed_point_keeps_invariant_vreg_and_drops_mutated_vreg() {
    const BASE_VA: u64 = 0x10000;
    const ENTRY_VA: u64 = 0x10800;
    const TAIL_VA: u64 = 0x12000;
    const PREHEADER_VA: u64 = 0x13000;
    const HEADER_VA: u64 = 0x13100;
    const EXIT_VA: u64 = 0x13200;

    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    let h_push4_8 = 0x10100;
    let mut push4_8 = vec![
        0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push4_8, h_push4_8, TAIL_VA);
    let h_lreg8 = 0x10200;
    let mut lreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x14, 0x38, 0x48, 0x83, 0xED, 0x08, 0x48,
        0x89, 0x55, 0x00,
    ];
    emit_jmp_rel32(&mut lreg8, h_lreg8, TAIL_VA);
    let h_sreg8 = 0x10300;
    let mut sreg8 = vec![
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48,
        0x89, 0x14, 0x38,
    ];
    emit_jmp_rel32(&mut sreg8, h_sreg8, TAIL_VA);
    let h_and8 = 0x10400;
    let mut and8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x21, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut and8, h_and8, TAIL_VA);
    let h_add8 = 0x10500;
    let mut add8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    emit_jmp_rel32(&mut add8, h_add8, TAIL_VA);
    let h_push_vsp = 0x10600;
    let mut push_vsp = vec![
        0x48, 0x89, 0xE8, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut push_vsp, h_push_vsp, TAIL_VA);
    let h_read8 = 0x10700;
    let mut read8 = vec![
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x89, 0x45, 0x00,
    ];
    emit_jmp_rel32(&mut read8, h_read8, TAIL_VA);
    let h_jump = 0x10900;
    let mut jump = vec![0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    emit_jmp_rel32(&mut jump, h_jump, TAIL_VA);
    let h_exit = 0x10A00;
    let exit_code = vec![0x48, 0x89, 0xEC, 0x58, 0xC3];

    let mut entry_code = vec![0x48, 0xBE];
    entry_code.extend_from_slice(&PREHEADER_VA.to_le_bytes());
    emit_jmp_rel32(&mut entry_code, ENTRY_VA, TAIL_VA);

    // Preheader: vreg[0x00] = 0x77 (invariant), vreg[0x08] = 1 (mutated), Jump HEADER_VA.
    let mut bc_pre = vec![1];
    bc_pre.extend_from_slice(&0x77u32.to_le_bytes());
    bc_pre.extend_from_slice(&[3, 0x00, 1]);
    bc_pre.extend_from_slice(&1u32.to_le_bytes());
    bc_pre.extend_from_slice(&[3, 0x08, 1]);
    bc_pre.extend_from_slice(&(HEADER_VA as u32).to_le_bytes());
    bc_pre.push(8);

    // Header (self-loop): vreg[0x08] = 2 (differs from preheader 1!),
    // CondBranch on (vreg[0x10] & 8) -> {HEADER_VA, EXIT_VA}.
    let mut bc_hdr = vec![1];
    bc_hdr.extend_from_slice(&2u32.to_le_bytes());
    bc_hdr.extend_from_slice(&[3, 0x08, 1]);
    bc_hdr.extend_from_slice(&(EXIT_VA as u32).to_le_bytes());
    bc_hdr.push(1);
    bc_hdr.extend_from_slice(&(HEADER_VA as u32).to_le_bytes());
    bc_hdr.push(6); // PushVsp8
    bc_hdr.extend_from_slice(&[2, 0x10, 1]);
    bc_hdr.extend_from_slice(&8u32.to_le_bytes());
    bc_hdr.extend_from_slice(&[4, 5, 7]);
    // Keep the chosen target, drop both candidates, push it back and jump.
    bc_hdr.extend_from_slice(&[3, 0x18, 3, 0x20, 3, 0x28, 2, 0x18, 8]);

    // Exit: LoadReg8(0x00) -> must keep 0x77!
    let bc_exit = vec![2, 0x00, 9];

    let mut entries = vec![h_exit; 10];
    entries[1] = h_push4_8;
    entries[2] = h_lreg8;
    entries[3] = h_sreg8;
    entries[4] = h_and8;
    entries[5] = h_add8;
    entries[6] = h_push_vsp;
    entries[7] = h_read8;
    entries[8] = h_jump;
    entries[9] = h_exit;

    let binary = build_register_vm_binary(
        &[
            (h_push4_8, push4_8),
            (h_lreg8, lreg8),
            (h_sreg8, sreg8),
            (h_and8, and8),
            (h_add8, add8),
            (h_push_vsp, push_vsp),
            (h_read8, read8),
            (h_jump, jump),
            (h_exit, exit_code),
            (ENTRY_VA, entry_code),
            (PREHEADER_VA, bc_pre),
            (HEADER_VA, bc_hdr),
            (EXIT_VA, bc_exit),
        ],
        TAIL_VA,
        &tail_code,
    );
    let layout = VmHandlerLayout {
        dispatcher_site: TAIL_VA + 10,
        handler_table: BASE_VA + 0x3800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("analysis");
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("fetch");
    let entry = extract_vm_entry(&binary, &analysis, ENTRY_VA).expect("entry");
    let cfg = trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 16, 64);
    assert_eq!(cfg.blocks.len(), 3);
    // Invariant vreg[0x00] = 0x77 survives preheader + self-loop meet into exit block!
    let rax = cfg.blocks[2]
        .exit_writes
        .iter()
        .find(|w| w.register == "RAX")
        .expect("RAX exit write");
    assert_eq!(rax.value, StackSym::Const { value: 0x77 });
    // Mutated vreg[0x08] is overwritten in header to 2 (not 1 from preheader).
    let v8 = cfg.blocks[1]
        .vreg_writes
        .iter()
        .find(|w| w.offset == 0x08)
        .expect("vreg 0x08 write");
    assert_eq!(v8.value, StackSym::Const { value: 2 });
}

#[test]
fn threaded_dispatch_extracts_delta_transform_chain_before_add_jmp() {
    const BASE_VA: u64 = 0x10000;
    let mut data = vec![0x90u8; 0x14000];
    let mut entry = Vec::new();
    emit_jmp_rel32(&mut entry, BASE_VA, BASE_VA + 0x2000);
    data[..entry.len()].copy_from_slice(&entry);

    // VMP 3.7.2-style delta chain (with vip advance + 1-bit rotate):
    //   add r9, 4; xor r10d, edi; rol r10d, 1; neg r10d; add r10d, 0x12345678; push rdi; xor [rsp], r10d; pop rdi; movslq r10, r10d; add rsi, r10; jmp rsi
    let chain = [
        0x49, 0x81, 0xC1, 0x04, 0x00, 0x00, 0x00, // add r9, 4
        0x41, 0x31, 0xFA, // xor r10d, edi
        0x41, 0xD1, 0xC2, // rol r10d, 1
        0x41, 0xF7, 0xDA, // neg r10d
        0x41, 0x81, 0xC2, 0x78, 0x56, 0x34, 0x12, // add r10d, 0x12345678
        0x57, // push rdi
        0x44, 0x31, 0x14, 0x24, // xor [rsp], r10d
        0x5F, // pop rdi
        0x4D, 0x63, 0xD2, // movslq r10, r10d
        0x49, 0x03, 0xF2, // add rsi, r10
        0xFF, 0xE6, // jmp rsi
    ];
    data[0x2020..0x2020 + chain.len()].copy_from_slice(&chain);

    let architecture = ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "x86-64".to_string(),
    };
    let mut binary =
        LoadedBinaryBuilder::new("synthetic-vmp3-delta".to_string(), DataBuffer::Heap(data))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE_VA)
            .entry_point(BASE_VA)
            .architecture(architecture)
            .arch_spec("x86:LE:64:default")
            .add_sections([
                section(".text", BASE_VA, 0, 0x1000, true, false),
                section(".G+P", BASE_VA + 0x2000, 0x2000, 0x12000, true, false),
            ])
            .build()
            .expect("build vmp3 delta image");
    binary.vm_protection = Some(
        VmRecognitionReport {
            schema_version: 1,
            verdict: VmRecognitionVerdict::Suspected,
            family: None,
            signals: vec![],
            virtualized_ranges: vec![],
            virtualized_entry_point: None,
            virtualized_functions: vec![],
            handler_patterns: vec![],
            limitations: vec![],
        }
        .into(),
    );
    let report = discover_threaded_dispatch(&binary, 4).expect("threaded report");
    assert_eq!(report.add_jmp_count, 1);
    let site = &report.add_jmp_sites[0];
    assert_eq!(site.target_reg, "RSI");
    assert_eq!(site.delta_reg, "R10");
    let delta = site.delta_info.as_ref().expect("delta_info");
    assert!(delta.sign_extended_32, "expected movslq sext4: {delta:?}");
    assert!(
        delta.updates_key_slot,
        "expected rolling-key update: {delta:?}"
    );
    assert!(
        delta.transform_ops.contains(&"xor".to_string())
            && delta.transform_ops.contains(&"neg".to_string())
            && delta.transform_ops.contains(&"add".to_string())
            && delta.transform_ops.contains(&"sext4".to_string()),
        "unexpected transform ops: {:?}",
        delta.transform_ops
    );

    // Compile the delta chain into a runnable rolling-key decoder and decode 3
    // encrypted transitions (stopping cleanly at the non-executable 3rd target).
    let add_va = site.site - 3;
    let prog = extract_threaded_delta_program(&binary, add_va, &site.target_reg, &site.delta_reg)
        .expect("compiled delta program");
    assert_eq!(prog.key_reg.as_deref(), Some("RDI"));
    assert_eq!(prog.vip_reg.as_deref(), Some("R9"));
    assert_eq!(prog.vip_step, 4);
    assert_eq!(prog.key_update_op, Some(TransformOp::Xor));

    let k0: u64 = 0x1122_3344;
    let enc = |delta: i32, key: u64| -> u32 {
        let d = delta as u32;
        d.wrapping_sub(0x1234_5678).wrapping_neg().rotate_right(1) ^ (key as u32)
    };
    let h0 = BASE_VA + 0x2000;
    let h1 = BASE_VA + 0x2400;
    let h2 = BASE_VA + 0x2100;
    let d0 = (h1 as i64 - h0 as i64) as i32;
    let d1 = (h2 as i64 - h1 as i64) as i32;
    let d2 = (0x0040_0000i64 - h2 as i64) as i32;
    let vip_va = BASE_VA + 0x3000;
    let mut stream_bytes = Vec::new();
    let mut k = k0;
    for d in [d0, d1, d2] {
        stream_bytes.extend_from_slice(&enc(d, k).to_le_bytes());
        k ^= d as u32 as u64;
    }
    let mut data2 = binary.data.as_slice().to_vec();
    data2[0x3000..0x3000 + stream_bytes.len()].copy_from_slice(&stream_bytes);
    let binary2 =
        LoadedBinaryBuilder::new("synthetic-vmp3-stream".to_string(), DataBuffer::Heap(data2))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE_VA)
            .entry_point(BASE_VA)
            .architecture(ArchitectureDescriptor {
                processor: "x86".to_string(),
                endian: "little".to_string(),
                bitness: 64,
                variant: "default".to_string(),
                abi: None,
                raw_machine: "x86-64".to_string(),
            })
            .arch_spec("x86:LE:64:default")
            .add_sections([
                section(".text", BASE_VA, 0, 0x1000, true, false),
                section(".G+P", BASE_VA + 0x2000, 0x2000, 0x12000, true, false),
            ])
            .build()
            .expect("build stream image");
    let decoded = decode_threaded_delta_stream(&binary2, &prog, vip_va, k0, h0, 8);
    assert_eq!(decoded.stop_reason, "non_executable_target");
    assert_eq!(decoded.steps.len(), 3);
    assert_eq!(decoded.steps[0].next_handler, h1);
    assert_eq!(decoded.steps[1].next_handler, h2);
    assert_eq!(decoded.steps[2].next_handler, 0x0040_0000);

    // Build a realistic direct-threaded VM entry stub:
    //   push r15; lea r9, [rip+disp_vip]; mov rdi, r9; lea rsi, [rip+disp_h0]; jmp rsi
    // and verify extract_threaded_vm_entry -> decode_threaded_delta_stream ->
    // trace_threaded_handler_block end-to-end.
    let entry_stub_va = BASE_VA + 0x2200;
    let mut stub = Vec::new();
    stub.extend_from_slice(&[0x41, 0x57]); // push r15
    // lea r9, [rip + disp_vip] (7 bytes; next RIP = entry_stub_va + 9)
    let disp_vip = (vip_va as i64 - (entry_stub_va as i64 + 9)) as i32;
    stub.extend_from_slice(&[0x4C, 0x8D, 0x0D]);
    stub.extend_from_slice(&disp_vip.to_le_bytes());
    // mov rdi, 0x11223344 (mov edi, imm32 = 5 bytes)
    stub.push(0xBF);
    stub.extend_from_slice(&(k0 as u32).to_le_bytes());
    // lea rsi, [rip + disp_h0] (7 bytes; next RIP = entry_stub_va + 21)
    let disp_h0 = (0x12020i64 - (entry_stub_va as i64 + 21)) as i32;
    stub.extend_from_slice(&[0x48, 0x8D, 0x35]);
    stub.extend_from_slice(&disp_h0.to_le_bytes());
    stub.extend_from_slice(&[0xFF, 0xE6]); // jmp rsi
    // Negative-control entry stub with a conditional branch before jmp rsi.
    let bad_stub_va = BASE_VA + 0x2240;
    let mut data3 = binary2.data.as_slice().to_vec();
    data3[0x2200..0x2200 + stub.len()].copy_from_slice(&stub);
    data3[0x2240..0x2244].copy_from_slice(&[0x74, 0x02, 0xFF, 0xE6]); // je +2; jmp rsi
    let binary3 =
        LoadedBinaryBuilder::new("synthetic-vmp3-full".to_string(), DataBuffer::Heap(data3))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE_VA)
            .entry_point(BASE_VA)
            .architecture(ArchitectureDescriptor {
                processor: "x86".to_string(),
                endian: "little".to_string(),
                bitness: 64,
                variant: "default".to_string(),
                abi: None,
                raw_machine: "x86-64".to_string(),
            })
            .arch_spec("x86:LE:64:default")
            .add_sections([
                section(".text", BASE_VA, 0, 0x1000, true, false),
                section(".G+P", BASE_VA + 0x2000, 0x2000, 0x12000, true, false),
            ])
            .build()
            .expect("build full threaded VM image");

    let t_entry = extract_threaded_vm_entry(&binary3, entry_stub_va, &prog)
        .expect("extract threaded vm entry");
    assert_eq!(t_entry.vip_start, vip_va);
    assert_eq!(t_entry.key_start, k0);
    assert_eq!(t_entry.handler_start, 0x12020);
    assert!(
        t_entry
            .entry_registers
            .iter()
            .any(|s| s.register == "R15" && s.stack_offset == 0),
        "expected pushed R15 slot at [RSP+0]: {:?}",
        t_entry.entry_registers
    );
    assert!(
        extract_threaded_vm_entry(&binary3, bad_stub_va, &prog).is_none(),
        "conditional entry stub must return None honestly"
    );

    let summary = trace_threaded_handler_block(&binary3, t_entry.handler_start, &prog, 128)
        .expect("threaded handler summary");
    assert!(summary.reaches_delta_dispatch);
    assert!(!summary.is_vm_exit);
    assert_eq!(summary.op_kind, VmThreadedHandlerOp::StoreMem);
    assert!(summary.native_stack_ops >= 2);
    assert!(
        summary.alu_ops.contains(&"xor".to_string())
            && summary.alu_ops.contains(&"neg".to_string())
            && summary.alu_ops.contains(&"add".to_string()),
        "unexpected handler alu_ops: {:?}",
        summary.alu_ops
    );

    // Mutated entry thunk using a concrete opaque branch (`xor eax, eax; jz target`)
    // and a `push addr; ret` trampoline must still resolve (vip, key, handler).
    let mut data4 = binary3.data.as_slice().to_vec();
    let thunk_va = BASE_VA + 0x2260;
    let tramp_va = BASE_VA + 0x2270;
    let thunk = [
        0x31, 0xC0, // xor eax, eax
        0x74, 0x0C, // jz tramp_va (+12 from 0x12264 = 0x12270)
        0x0F, 0x0B, // ud2 (dead arm)
    ];
    data4[0x2260..0x2260 + thunk.len()].copy_from_slice(&thunk);
    let mut tramp = vec![0x68]; // push imm32 (entry_stub_va)
    tramp.extend_from_slice(&(entry_stub_va as u32).to_le_bytes());
    tramp.push(0xC3); // ret
    data4[0x2270..0x2270 + tramp.len()].copy_from_slice(&tramp);
    let _ = (thunk_va, tramp_va);
    let binary4 =
        LoadedBinaryBuilder::new("synthetic-vmp3-sliced".to_string(), DataBuffer::Heap(data4))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE_VA)
            .entry_point(BASE_VA)
            .architecture(ArchitectureDescriptor {
                processor: "x86".to_string(),
                endian: "little".to_string(),
                bitness: 64,
                variant: "default".to_string(),
                abi: None,
                raw_machine: "x86-64".to_string(),
            })
            .arch_spec("x86:LE:64:default")
            .add_sections([
                section(".text", BASE_VA, 0, 0x1000, true, false),
                section(".G+P", BASE_VA + 0x2000, 0x2000, 0x12000, true, false),
            ])
            .build()
            .expect("build sliced threaded VM image");
    let sliced = extract_threaded_vm_entry(&binary4, thunk_va, &prog)
        .expect("sliced opaque-branch + push/ret entry");
    assert_eq!(sliced.vip_start, vip_va);
    assert_eq!(sliced.key_start, k0);
    assert_eq!(sliced.handler_start, 0x12020);
    assert_eq!(sliced.branches_explored, 1);
    assert_eq!(sliced.returns_followed, 1);
    assert!(
        sliced.limitations.is_empty(),
        "concrete opaque branch must not be marked speculative: {:?}",
        sliced.limitations
    );
}

// Untrusted input and incomplete recognition.

const ROBUST_TAIL_VA: u64 = 0x12000;
const ROBUST_ENTRY_VA: u64 = 0x10800;
const ROBUST_BLOCK_VA: u64 = 0x13000;
const ROBUST_EXIT_VA: u64 = 0x10F00;
const ROBUST_POINTER_VA: u64 = 0x10F80;

/// `mov eax,[rsi]; add rsi,4; sub rbp,8; mov [rbp],rax`
const PUSH4_8_STUB: [u8; 14] = [
    0x8B, 0x06, 0x48, 0x83, 0xC6, 0x04, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
];

/// A register VM whose entry stub runs `prologue` and then fetches from
/// `vip`. Opcode `i + 1` runs `handlers[i]`; opcode 0 and the last opcode
/// exit.
fn robust_vm(
    handlers: &[&[u8]],
    prologue: &[u8],
    vip: u64,
    bytecode: &[u8],
) -> (LoadedBinary, VmRegisterAnalysis) {
    // mov al,[rsi]; lea rsi,[rsi+1]; movzx rax,al; mov rdx,[r12+rax*8]; jmp rdx
    let tail_code = [
        0x8A, 0x06, 0x48, 0x8D, 0x76, 0x01, 0x48, 0x0F, 0xB6, 0xC0, 0x49, 0x8B, 0x14, 0xC4, 0xFF,
        0xE2,
    ];
    // mov rsp,rbp; ret
    let mut stubs = vec![(ROBUST_EXIT_VA, vec![0x48, 0x89, 0xEC, 0xC3])];
    let mut entries = vec![ROBUST_EXIT_VA];
    for (index, body) in handlers.iter().enumerate() {
        let address = 0x10100 + index as u64 * 0x100;
        let mut stub = body.to_vec();
        emit_jmp_rel32(&mut stub, address, ROBUST_TAIL_VA);
        stubs.push((address, stub));
        entries.push(address);
    }
    entries.push(ROBUST_EXIT_VA);
    // Never dispatched: a tail is only recognized as shared once three
    // handlers jump to it.
    for index in 0..3u64 {
        let address = 0x10C00 + index * 0x40;
        let mut stub = vec![0x48, 0x83, 0xC5, 0x08]; // add rbp, 8
        emit_jmp_rel32(&mut stub, address, ROBUST_TAIL_VA);
        stubs.push((address, stub));
        entries.push(address);
    }
    let mut entry_code = prologue.to_vec();
    if vip != 0 {
        // movabs rsi, vip
        entry_code.extend_from_slice(&[0x48, 0xBE]);
        entry_code.extend_from_slice(&vip.to_le_bytes());
    }
    emit_jmp_rel32(&mut entry_code, ROBUST_ENTRY_VA, ROBUST_TAIL_VA);
    stubs.push((ROBUST_ENTRY_VA, entry_code));
    if vip != 0 {
        stubs.push((vip, bytecode.to_vec()));
    } else {
        // The prologue loads the VIP itself, from this slot.
        stubs.push((ROBUST_POINTER_VA, ROBUST_BLOCK_VA.to_le_bytes().to_vec()));
        stubs.push((ROBUST_BLOCK_VA, bytecode.to_vec()));
    }
    let binary = build_register_vm_binary(&stubs, ROBUST_TAIL_VA, &tail_code);
    let layout = VmHandlerLayout {
        dispatcher_site: ROBUST_TAIL_VA + 10,
        handler_table: 0x13800,
        handler_entries: entries,
        pointer_size: 8,
    };
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 16)
        .expect("register handler analysis");
    (binary, analysis)
}

fn robust_cfg(handlers: &[&[u8]], bytecode: &[u8]) -> VmLiftedCfg {
    let (binary, analysis) = robust_vm(handlers, &[], ROBUST_BLOCK_VA, bytecode);
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("fetch");
    let entry = extract_vm_entry(&binary, &analysis, ROBUST_ENTRY_VA).expect("entry");
    trace_register_vm_cfg(&binary, &analysis, &fetch, &entry, 8, 512)
}

fn truncation_reason(cfg: &VmLiftedCfg) -> &str {
    match &cfg.blocks[0].terminator {
        VmBlockTerminator::Truncated { reason } => reason,
        other => panic!("expected a truncated block, got {other:?}"),
    }
}

#[test]
fn a_bytecode_block_that_doubles_a_value_is_truncated_at_the_budget() {
    // movzx eax,[rsi]; inc rsi; mov rdx,[rax+rdi]; sub rbp,8; mov [rbp],rdx
    let load_reg: &[u8] = &[
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x14, 0x38, 0x48, 0x83, 0xED, 0x08, 0x48,
        0x89, 0x55, 0x00,
    ];
    let push_vsp: &[u8] = &[
        0x48, 0x89, 0xE8, 0x48, 0x83, 0xED, 0x08, 0x48, 0x89, 0x45, 0x00,
    ];
    let read8: &[u8] = &[
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x89, 0x45, 0x00,
    ];
    let add8: &[u8] = &[
        0x48, 0x8B, 0x45, 0x00, 0x48, 0x01, 0x45, 0x08, 0x48, 0x83, 0xC5, 0x08,
    ];
    // LoadReg, then twenty times "duplicate the top and add".
    let mut bytecode = vec![1, 0x00];
    for _ in 0..20 {
        bytecode.extend_from_slice(&[2, 3, 4]);
    }
    bytecode.push(5);
    let cfg = robust_cfg(&[load_reg, push_vsp, read8, add8], &bytecode);
    assert_eq!(truncation_reason(&cfg), "symbolic_expression_budget");
}

#[test]
fn an_unresolved_vsp_reload_truncates_the_block() {
    // mov rbp,[rbp]
    let pop_vsp: &[u8] = &[0x48, 0x8B, 0x6D, 0x00];
    let cfg = robust_cfg(&[&PUSH4_8_STUB, pop_vsp], &[1, 5, 0, 0, 0, 2, 3]);
    assert_eq!(truncation_reason(&cfg), "unresolved_vsp");
}

#[test]
fn an_operand_cut_by_the_section_end_is_not_zero_padded() {
    // Opcode 1 wants four operand bytes; the section holds two.
    let vip = 0x13FFD;
    let (binary, analysis) = robust_vm(&[&PUSH4_8_STUB], &[], vip, &[1, 0xAA, 0xBB]);
    let fetch = extract_opcode_fetch(&binary, &analysis).expect("fetch");
    let entry = extract_vm_entry(&binary, &analysis, ROBUST_ENTRY_VA).expect("entry");
    let stream = decode_register_vm_bytecode(&binary, &analysis, &fetch, &entry, 8);
    assert!(stream.instructions.is_empty(), "{:?}", stream.instructions);
    assert!(
        stream.stop_reason.starts_with("unmapped_operand_read"),
        "{}",
        stream.stop_reason
    );
}

#[test]
fn a_wide_load_in_the_entry_stub_does_not_panic() {
    // movabs rax, BLOCK; movdqu xmm0,[rax]: one 16-byte load
    let mut prologue = vec![0x48, 0xB8];
    prologue.extend_from_slice(&ROBUST_BLOCK_VA.to_le_bytes());
    prologue.extend_from_slice(&[0xF3, 0x0F, 0x6F, 0x00]);
    let (binary, analysis) = robust_vm(&[], &prologue, ROBUST_BLOCK_VA, &[0x00]);
    let entry = extract_vm_entry(&binary, &analysis, ROBUST_ENTRY_VA).expect("entry");
    assert_eq!(entry.vip_start, ROBUST_BLOCK_VA);
}

#[test]
fn a_pointer_cut_by_the_section_end_is_not_zero_padded() {
    let binary = build_register_vm_binary(&[], ROBUST_TAIL_VA, &[0xC3]);
    assert_eq!(read_pointer_le(&binary, 0x14000 - 3, 8), None);
}

fn one_block_cfg(vreg_writes: Vec<VmVregEffect>, terminator: VmBlockTerminator) -> VmLiftedCfg {
    VmLiftedCfg {
        entry: VmEntryState {
            entry_stub: 0x1000,
            vip_start: 0x2000,
            key_start: 0x2000,
            table_base: None,
            fetch_tail: None,
            blocks_traced: 1,
            ops_inspected: 0,
            entry_registers: vec![],
            return_slot: None,
        },
        blocks: vec![VmLiftedBlock {
            start_vip: 0x2000,
            key_start: 0x2000,
            instruction_count: 1,
            vsp_delta: 0,
            entry_vsp_offset: Some(0),
            vreg_writes,
            exit_writes: vec![],
            mem_writes: vec![],
            calls: vec![],
            terminator,
            successors: vec![],
        }],
        limitations: vec![],
    }
}

#[test]
fn a_truncated_block_is_not_lowered() {
    let cfg = one_block_cfg(
        vec![],
        VmBlockTerminator::Truncated {
            reason: "unresolved_handler".to_string(),
        },
    );
    let error = lower_lifted_cfg_to_pcode(&cfg).expect_err("incomplete CFG");
    assert!(error.contains("unresolved_handler"), "{error}");
}

#[test]
fn a_branch_to_a_block_that_was_not_lifted_is_not_lowered() {
    let cfg = one_block_cfg(vec![], VmBlockTerminator::Jump { target: 0x3000 });
    let error = lower_lifted_cfg_to_pcode(&cfg).expect_err("incomplete CFG");
    assert!(error.contains("0x3000"), "{error}");
}

#[test]
fn an_over_deep_value_is_not_lowered_as_an_undefined_temporary() {
    let mut value = StackSym::EntryVreg { offset: 0, size: 8 };
    for _ in 0..100 {
        value = StackSym::Not {
            width: 8,
            inner: Box::new(value),
        };
    }
    let cfg = one_block_cfg(
        vec![VmVregEffect {
            offset: 8,
            size: 8,
            value,
        }],
        VmBlockTerminator::Exit,
    );
    let error = lower_lifted_cfg_to_pcode(&cfg).expect_err("over-deep value");
    assert!(error.contains("too deep"), "{error}");
}

/// A negative control: an ordinary jump table in a section that merely carries
/// a protector's name must not come out as a devirtualized program.
#[test]
fn a_plain_jump_table_with_a_protector_section_name_is_not_devirtualized() {
    let mut data = vec![0u8; 0x3000];
    // jmp qword ptr [rax*8 + TABLE_VA]
    data[..3].copy_from_slice(&[0xFF, 0x24, 0xC5]);
    data[3..7].copy_from_slice(&(TABLE_VA as u32).to_le_bytes());
    for case in 0..4u64 {
        // mov eax, case; ret
        let at = 0x100 + case as usize * 0x10;
        data[at..at + 6].copy_from_slice(&[0xB8, case as u8, 0, 0, 0, 0xC3]);
        let slot = 0x1000 + case as usize * 8;
        data[slot..slot + 8].copy_from_slice(&(0x1100 + case * 0x10).to_le_bytes());
    }
    let mut binary = LoadedBinaryBuilder::new("plain-switch".to_string(), DataBuffer::Heap(data))
        .format("PE64")
        .is_64bit(true)
        .image_base(0x1000)
        .entry_point(DISPATCHER)
        .arch_spec("x86:LE:64:default")
        .add_sections([
            section(".vmp0", 0x1000, 0, 0x1000, true, false),
            section(".rdata", 0x2000, 0x1000, 0x1000, false, false),
        ])
        .build()
        .expect("build switch image");
    binary.vm_protection = Some(detect_vm_protection(&binary).into());

    let config = VmDevirtConfig::default();
    let layout = discover_handler_layout(&binary, &config)
        .expect("layout")
        .expect("the table itself is found");
    assert!(analyze_vm_handlers(&binary, &config).is_err());
    let analysis = analyze_register_vm_handlers(&binary, &layout, &VmRegisterLayout::default(), 8)
        .expect("register analysis");
    assert!(extract_opcode_fetch(&binary, &analysis).is_err());
}

#[test]
fn a_loop_whose_stack_keeps_growing_is_truncated() {
    // mov rsi,[rbp]; add rbp,8
    let jump: &[u8] = &[0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    // Push a value that stays, push the block's own address, jump to it.
    let mut bytecode = vec![1, 7, 0, 0, 0, 1];
    bytecode.extend_from_slice(&(ROBUST_BLOCK_VA as u32).to_le_bytes());
    bytecode.push(2);
    let cfg = robust_cfg(&[&PUSH4_8_STUB, jump], &bytecode);
    assert_eq!(truncation_reason(&cfg), "loop_state_not_converged");
}

#[test]
fn an_entry_stub_reads_a_rip_relative_value() {
    // mov rsi,[rip+disp32]
    let mut prologue = vec![0x48, 0x8B, 0x35];
    let displacement = (ROBUST_POINTER_VA - (ROBUST_ENTRY_VA + 7)) as u32;
    prologue.extend_from_slice(&displacement.to_le_bytes());
    let (binary, analysis) = robust_vm(&[], &prologue, 0, &[0x00]);
    let entry = extract_vm_entry(&binary, &analysis, ROBUST_ENTRY_VA).expect("entry");
    assert_eq!(entry.vip_start, ROBUST_BLOCK_VA);
}

#[test]
fn a_jump_removes_the_whole_stack_slot_its_target_came_from() {
    // movzx eax,[rsi]; inc rsi; mov rdx,[rbp]; add rbp,8; mov [rax+rdi],rdx
    let store_reg: &[u8] = &[
        0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48,
        0x89, 0x14, 0x38,
    ];
    // mov esi,[rbp]; add rbp,8
    let jump: &[u8] = &[0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08];
    const NEXT: u64 = 0x13100;
    // Push a marker and the next block's address, then jump.
    let mut bytecode = vec![1, 0xAA, 0, 0, 0, 1];
    bytecode.extend_from_slice(&(NEXT as u32).to_le_bytes());
    bytecode.push(2);
    bytecode.resize((NEXT - ROBUST_BLOCK_VA) as usize, 0);
    // Store the marker in vreg 0x10 and exit.
    bytecode.extend_from_slice(&[3, 0x10, 4]);
    let cfg = robust_cfg(&[&PUSH4_8_STUB, jump, store_reg], &bytecode);
    assert_eq!(cfg.blocks.len(), 2, "{:?}", cfg.blocks[0].terminator);
    let marker = cfg.blocks[1]
        .vreg_writes
        .iter()
        .find(|write| write.offset == 0x10)
        .expect("vreg 0x10");
    assert_eq!(marker.value, StackSym::Const { value: 0xAA });
}

#[test]
fn a_jump_that_transforms_its_target_is_not_followed_to_the_raw_slot() {
    // mov rsi,[rbp]; add rbp,8; not rsi
    let jump: &[u8] = &[
        0x48, 0x8B, 0x75, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48, 0xF7, 0xD6,
    ];
    let mut bytecode = vec![1];
    bytecode.extend_from_slice(&(ROBUST_EXIT_VA as u32).to_le_bytes());
    bytecode.push(2);
    let cfg = robust_cfg(&[&PUSH4_8_STUB, jump], &bytecode);
    assert_eq!(truncation_reason(&cfg), "unmodeled_jump");
}

/// `movzx eax,[rsi]; inc rsi; mov rdx,[rbp]; add rbp,8; mov [rax+rdi],rdx`
const POP_TO_VREG_STUB: [u8; 18] = [
    0x0F, 0xB6, 0x06, 0x48, 0xFF, 0xC6, 0x48, 0x8B, 0x55, 0x00, 0x48, 0x83, 0xC5, 0x08, 0x48, 0x89,
    0x14, 0x38,
];

#[test]
fn an_exit_that_takes_the_caller_return_address_is_a_return() {
    // Exit at once, and after a balanced push and pop.
    for bytecode in [&[0u8][..], &[1, 7, 0, 0, 0, 2, 0x10, 0]] {
        let cfg = robust_cfg(&[&PUSH4_8_STUB, &POP_TO_VREG_STUB], bytecode);
        assert_eq!(cfg.blocks[0].terminator, VmBlockTerminator::Exit);
        lower_lifted_cfg_to_pcode(&cfg).expect("a real return lowers");
    }
}

#[test]
fn an_exit_that_continues_elsewhere_is_not_a_return() {
    // Push an address and exit to it (how a VM leaves to run an instruction
    // natively), and exit with the stack one slot past the return address.
    for bytecode in [&[1u8, 0x00, 0x31, 0x01, 0x00, 0][..], &[2, 0x10, 0]] {
        let cfg = robust_cfg(&[&PUSH4_8_STUB, &POP_TO_VREG_STUB], bytecode);
        assert_eq!(truncation_reason(&cfg), "vm_exit_is_not_a_return");
        assert!(lower_lifted_cfg_to_pcode(&cfg).is_err());
    }
}

#[test]
fn a_call_that_takes_more_than_its_target_slot_is_not_classified_as_call() {
    // mov rax,[rbp]; add rbp,16; call rax
    let call: &[u8] = &[0x48, 0x8B, 0x45, 0x00, 0x48, 0x83, 0xC5, 0x10, 0xFF, 0xD0];
    let (_, analysis) = robust_vm(&[call], &[], ROBUST_BLOCK_VA, &[0x00]);
    let handler = analysis
        .unique_handlers
        .iter()
        .find(|handler| handler.entry == 0x10100)
        .expect("call handler");
    assert_ne!(handler.op, Some(VmRegisterHandlerOp::Call));
}
