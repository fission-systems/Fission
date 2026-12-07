use super::*;

/// One x86-32 instruction's p-code, tagged with its address.
fn ops_at(address: u64, ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>) -> Vec<PcodeOp> {
    ops.into_iter()
        .map(|(opcode, output, inputs)| PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        })
        .collect()
}

fn esp() -> Varnode {
    reg(0x10, 4)
}

fn ebp() -> Varnode {
    reg(0x14, 4)
}

fn eax() -> Varnode {
    reg(0x0, 4)
}

/// `push value`: `tmp = value; esp -= 4; *esp = tmp`.
fn push(address: u64, value: Varnode, tmp: u64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![
            (PcodeOpcode::Copy, Some(uniq(tmp, 4)), vec![value]),
            (PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(4, 4)]),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), esp(), uniq(tmp, 4)],
            ),
        ],
    )
}

/// `lea dest, [ebp + disp]`.
fn lea_frame(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![ebp(), cst(disp, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x6600, 4)]),
        ],
    )
}

/// `movsx dest, word ptr [ebp + disp]`.
fn movsx_word_frame(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6700, 4)),
                vec![ebp(), cst(disp, 4)],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17400, 2)),
                vec![cst(3, 4), uniq(0x6700, 4)],
            ),
            (PcodeOpcode::IntSExt, Some(dest), vec![uniq(0x17400, 2)]),
        ],
    )
}

/// `call target` with the return-address push the instruction lowers to.
fn call(address: u64, length: u64, target: u64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![
            (PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(4, 4)]),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), esp(), cst((address + length) as i64, 4)],
            ),
            (PcodeOpcode::Call, None, vec![cst(target as i64, 4)]),
        ],
    )
}

/// `add esp, k`.
fn release_stack(address: u64, bytes: i64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![(PcodeOpcode::IntAdd, Some(esp()), vec![esp(), cst(bytes, 4)])],
    )
}

/// `cmp eax, imm; jz target`, reduced to the zero flag the branch reads.
fn cmp_jz(address: u64, imm: i64, target: u64) -> Vec<PcodeOp> {
    let zf = reg(0x206, 1);
    let mut ops = ops_at(
        address,
        vec![
            (
                PcodeOpcode::IntSub,
                Some(uniq(0x28c00, 4)),
                vec![eax(), cst(imm, 4)],
            ),
            (
                PcodeOpcode::IntEqual,
                Some(zf.clone()),
                vec![uniq(0x28c00, 4), cst(0, 4)],
            ),
        ],
    );
    ops.extend(ops_at(
        address + 5,
        vec![(PcodeOpcode::CBranch, None, vec![cst(target as i64, 4), zf])],
    ));
    ops
}

fn ret(address: u64, value: i64) -> Vec<PcodeOp> {
    let mut ops = ops_at(
        address,
        vec![(PcodeOpcode::Copy, Some(eax()), vec![cst(value, 4)])],
    );
    ops.extend(ops_at(
        address + 5,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    ops
}

fn numbered(ops: Vec<Vec<PcodeOp>>) -> Vec<PcodeOp> {
    ops.into_iter().flatten().collect()
}

fn block(index: u32, ops: Vec<Vec<PcodeOp>>) -> PcodeBasicBlock {
    let ops = numbered(ops);
    PcodeBasicBlock {
        index,
        start_address: ops[0].address,
        successors: vec![],
        ops,
    }
}

/// A loop headed by the reload of an out-parameter, as an x86-32 compiler
/// emits it:
///
/// ```text
///       push  1
///       lea   eax, [ebp-4]
///       push  eax
///       call  f                   ; f(&local_4, 1) writes local_4
///       add   esp, 8
///       cmp   eax, 1
///       jz    head
///       ret 14
/// head: movsx eax, word [ebp-4]   ; reload the out-parameter
///       cmp   eax, 0x7fff
///       jz    done
///       push  1
///       lea   eax, [ebp-4]
///       push  eax
///       call  f
///       add   esp, 8
///       cmp   eax, 1
///       jz    head
///       ret 0
/// done: ret 1
/// ```
///
/// Both edges into `head` come from a call, so `eax` arrives holding a call
/// result on each. The `movsx` overwrites it before the comparison reads it.
fn out_param_loop() -> PcodeFunction {
    let mut func = PcodeFunction {
        blocks: vec![
            block(
                0,
                vec![
                    push(0x400f00, ebp(), 0x41600),
                    ops_at(
                        0x400f01,
                        vec![(PcodeOpcode::Copy, Some(ebp()), vec![esp()])],
                    ),
                    ops_at(
                        0x400f03,
                        vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(0x80, 4)])],
                    ),
                    push(0x400f06, cst(1, 4), 0x88900),
                    lea_frame(0x400f08, eax(), -4),
                    push(0x400f0b, eax(), 0x41600),
                    call(0x400f0c, 5, 0x401100),
                    release_stack(0x400f11, 8),
                    cmp_jz(0x400f14, 1, 0x401000),
                ],
            ),
            block(1, vec![ret(0x400f20, 14)]),
            block(
                2,
                vec![
                    movsx_word_frame(0x401000, eax(), -4),
                    cmp_jz(0x401004, 0x7fff, 0x401040),
                ],
            ),
            block(
                3,
                vec![
                    push(0x40100f, cst(1, 4), 0x88900),
                    lea_frame(0x401011, eax(), -4),
                    push(0x401014, eax(), 0x41600),
                    call(0x401015, 5, 0x401100),
                    release_stack(0x40101a, 8),
                    cmp_jz(0x40101d, 1, 0x401000),
                ],
            ),
            block(4, vec![ret(0x401028, 0)]),
            block(5, vec![ret(0x401040, 1)]),
        ],
    };
    for (seq, op) in func
        .blocks
        .iter_mut()
        .flat_map(|b| b.ops.iter_mut())
        .enumerate()
    {
        op.seq_num = seq as u32;
    }
    func
}

fn render(func: &PcodeFunction) -> String {
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.format = "PE".to_string();
    render_mlil_preview(func, "caller", 0x400f00, &options).expect("preview render should succeed")
}

#[test]
fn loop_head_comparison_reads_the_reloaded_out_parameter() {
    let rendered = render(&out_param_loop());
    // Read through the back edge, the comparison took `f`'s result:
    // `if (eax == 32767)`.
    assert!(!rendered.contains("eax == 32767"), "{rendered}");
    assert!(rendered.contains("(short)local_4 == 32767"), "{rendered}");
    // The same walk named the `lea` the call is passed `eax` as well. Both
    // pushes reach the call (`add esp, 8` releases two slots), so it reads
    // `f(&local_4, 1)` as the listing above writes it.
    assert!(rendered.contains("sub_401100(&local_4, 1)"), "{rendered}");
}

/// `mov dest, [esp + disp]`.
fn load_esp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    ops_at(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x7600, 4)),
                vec![cst(disp, 4), esp()],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), uniq(0x7600, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x17300, 4)]),
        ],
    )
}

/// `mov [esp + disp], src`; a zero `disp` stores through the bare `esp`.
fn store_esp(address: u64, disp: i64, src: Varnode) -> Vec<PcodeOp> {
    let mut ops = vec![(PcodeOpcode::Copy, Some(uniq(0xa400, 4)), vec![src])];
    let pointer = if disp == 0 {
        esp()
    } else {
        ops.push((
            PcodeOpcode::IntAdd,
            Some(uniq(0x7600, 4)),
            vec![cst(disp, 4), esp()],
        ));
        uniq(0x7600, 4)
    };
    ops.push((
        PcodeOpcode::Store,
        None,
        vec![cst(3, 4), pointer, uniq(0xa400, 4)],
    ));
    ops_at(address, ops)
}

/// `add eax, eax; ret`.
fn double_and_return(address: u64) -> Vec<PcodeOp> {
    let mut ops = ops_at(
        address,
        vec![(PcodeOpcode::IntAdd, Some(eax()), vec![eax(), eax()])],
    );
    ops.extend(ops_at(
        address + 2,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    ops
}

fn render_single_block(blocks: Vec<Vec<PcodeOp>>) -> String {
    let mut func = PcodeFunction {
        blocks: vec![block(0, blocks)],
    };
    for (seq, op) in func
        .blocks
        .iter_mut()
        .flat_map(|b| b.ops.iter_mut())
        .enumerate()
    {
        op.seq_num = seq as u32;
    }
    render(&func)
}

/// `int v = a; f(&v); return v * 2;` with the outgoing area one slot wide and
/// `v` right above it, as clang -O2 lays it out for i386 cdecl:
///
/// ```text
///   push ebx ; sub esp, 8
///   mov  eax, [esp+0x10]      ; a
///   mov  [esp+4], eax         ; v = a, a slot above the outgoing area
///   lea  eax, [esp+4]
///   mov  [esp], eax           ; the one argument: &v
///   call f
///   mov  eax, [esp+4]         ; v
///   add  eax, eax
///   add  esp, 8 ; pop ebx ; ret
/// ```
///
/// `[esp+4]` is a staged store like the argument's, but its address is what
/// the callee is handed: it is the caller's memory, not a second argument.
#[test]
fn an_address_taken_slot_above_the_outgoing_area_is_not_an_argument() {
    let rendered = render_single_block(vec![
        push(0x401000, reg(0xc, 4), 0x41600),
        ops_at(
            0x401001,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        load_esp(0x401004, eax(), 0x10),
        store_esp(0x401008, 4, eax()),
        ops_at(
            0x40100c,
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(uniq(0x7600, 4)),
                    vec![cst(4, 4), esp()],
                ),
                (PcodeOpcode::Copy, Some(eax()), vec![uniq(0x7600, 4)]),
            ],
        ),
        store_esp(0x401010, 0, eax()),
        call(0x401013, 5, 0x401100),
        load_esp(0x401018, eax(), 4),
        double_and_return(0x40101c),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("(&local_"), "{rendered}");
    assert!(!call.contains(", "), "v is no second argument: {rendered}");
    let init = rendered
        .lines()
        .position(|line| line.contains("= param_1;"))
        .unwrap_or_else(|| panic!("v = a is lost in:\n{rendered}"));
    let at_call = rendered
        .lines()
        .position(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .expect("call line");
    assert!(init < at_call, "v is set before the call: {rendered}");
}

/// The same function as clang builds it for PE x86, where `v` lives in a slot
/// a `push` reserved:
///
/// ```text
///   push eax                  ; reserve v
///   mov  eax, [esp+8]         ; a
///   mov  [esp], eax           ; v = a, through the bare esp
///   mov  eax, esp
///   push eax                  ; the one argument: &v
///   call f
///   add  esp, 4
///   mov  eax, [esp]           ; v
///   add  eax, eax
///   pop  ecx ; ret
/// ```
///
/// `mov [esp], eax` goes through the bare stack pointer like a push does, but
/// no `esp` write precedes it in its instruction: it is not a pushed
/// argument, and the later `push` moved `esp` below it.
#[test]
fn a_store_through_the_bare_esp_after_a_push_is_not_an_argument() {
    let rendered = render_single_block(vec![
        push(0x401010, eax(), 0x41600),
        load_esp(0x401011, eax(), 8),
        store_esp(0x401015, 0, eax()),
        ops_at(
            0x401018,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
        ),
        push(0x40101a, eax(), 0x41600),
        call(0x40101b, 5, 0x401000),
        release_stack(0x401020, 4),
        load_esp(0x401023, eax(), 0),
        double_and_return(0x401026),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401000(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("(&local_"), "&v is the argument: {rendered}");
    assert!(!call.contains("param_1"), "a is no argument: {rendered}");
    assert!(rendered.contains("= param_1;"), "v = a is kept: {rendered}");
    assert!(
        !rendered.contains("esp"),
        "no raw stack pointer: {rendered}"
    );
}
