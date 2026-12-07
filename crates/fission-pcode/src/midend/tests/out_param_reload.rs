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
    // `movsx eax, word [ebp-4]` is a sign extension of the 16-bit slot.
    assert!(rendered.contains("(int)local_4 == 32767"), "{rendered}");
    // The same walk named the `lea` the call is passed `eax` as well. Both
    // pushes reach the call (`add esp, 8` releases two slots), so it reads
    // `f(&local_4, 1)` as the listing above writes it.
    assert!(rendered.contains("sub_401100(&local_4, 1)"), "{rendered}");
}

/// `mov dest, [esp + disp]`.
fn load_esp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    let loaded = uniq(0x17300 + address, 4);
    ops_at(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x7600 + address, 4)),
                vec![cst(disp, 4), esp()],
            ),
            (
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![cst(3, 4), uniq(0x7600 + address, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![loaded]),
        ],
    )
}

/// `mov [esp + disp], src`; a zero `disp` stores through the bare `esp`.
fn store_esp(address: u64, disp: i64, src: Varnode) -> Vec<PcodeOp> {
    let staged = uniq(0xa400 + address, 4);
    let mut ops = vec![(PcodeOpcode::Copy, Some(staged.clone()), vec![src])];
    let pointer = if disp == 0 {
        esp()
    } else {
        ops.push((
            PcodeOpcode::IntAdd,
            Some(uniq(0x7600 + address, 4)),
            vec![cst(disp, 4), esp()],
        ));
        uniq(0x7600 + address, 4)
    };
    ops.push((PcodeOpcode::Store, None, vec![cst(3, 4), pointer, staged]));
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
    // The reload after `add esp, 4` reads the slot the store wrote and the
    // call was handed, not another local.
    let local = call
        .split("(&")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .unwrap_or_else(|| panic!("no local in {call}"));
    assert!(
        rendered.contains(&format!("{local} = param_1;"))
            && rendered.contains(&format!("return {local} << 1;")),
        "the return reads the initialised {local}: {rendered}"
    );
}

/// `push ecx; mov edx, [esp+8]; mov [esp], edx; push fmt; call f; add esp,
/// 8`: MSVC's shape for a stack slot reserved by a push and then filled by a
/// store (a float argument is `fstp [esp]`). `f(fmt, a)`: the staged store is
/// the second argument, and the reserved push below it is overwritten.
#[test]
fn a_staged_store_into_a_pushed_slot_and_a_later_push_are_both_arguments() {
    let edx = || reg(0x8, 4);
    let rendered = render_single_block(vec![
        push(0x401000, reg(0x4, 4), 0x41600),
        load_esp(0x401001, edx(), 8),
        store_esp(0x401005, 0, edx()),
        push(0x401008, cst(0x402000, 4), 0x88900),
        call(0x40100d, 5, 0x401100),
        release_stack(0x401012, 8),
        double_and_return(0x401015),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(4202496, param_1)"),
        "fmt first, then the staged value: {rendered}"
    );
}

/// `sub esp, 8; mov [esp], ecx; mov [esp+4], edx; mov eax, esp; call f`: a
/// cdecl callee reads no register, so `eax` holding a stack address hands it
/// nothing, and both staged stores are its arguments.
#[test]
fn a_scratch_register_holding_a_stack_address_does_not_hide_the_arguments() {
    let rendered = render_single_block(vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 4, reg(0x8, 4)),
        ops_at(
            0x401009,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
        ),
        call(0x40100b, 5, 0x401100),
        release_stack(0x401010, 8),
        double_and_return(0x401013),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(param_1, param_2)"),
        "two arguments: {rendered}"
    );
}

/// Renders one block of 32-bit ARM p-code (`r0` is `0x20`, `r1` `0x24`, `sp`
/// `0x54` in its SLEIGH register space).
fn render_arm_single_block(blocks: Vec<Vec<PcodeOp>>) -> String {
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
    let options = preview_options_for(CallingConvention::Arm32);
    render_mlil_preview(&func, "caller", 0x10000, &options).expect("preview render should succeed")
}

/// `ldm`/`pop` style: the stack pointer is copied into a scratch register
/// after `add sp, sp, #8` and the address of the word `4` bytes above it is
/// returned. The per-site stack-pointer table does not follow ARM's `sp`, so
/// it reads the pointer as unmoved; the copy must stay a plain register, not
/// become the address of a slot that table names (`&local_10 + 4` is 16
/// bytes off the word the code reads).
#[test]
fn a_copy_of_sp_after_an_untracked_sp_adjustment_is_not_a_local_address() {
    let sp = || reg(0x54, 4);
    let r0 = || reg(0x20, 4);
    let r1 = || reg(0x24, 4);
    let rendered = render_arm_single_block(vec![
        ops_at(
            0x10000,
            vec![(PcodeOpcode::IntSub, Some(sp()), vec![sp(), cst(16, 4)])],
        ),
        ops_at(
            0x10004,
            vec![(PcodeOpcode::Store, None, vec![cst(3, 4), sp(), r0()])],
        ),
        ops_at(
            0x10008,
            vec![(PcodeOpcode::IntAdd, Some(sp()), vec![sp(), cst(8, 4)])],
        ),
        // `add sp, sp, r2`: a stack adjustment no frame model can follow, so
        // the function's slots are named locals, not one frame aggregate.
        ops_at(
            0x1000a,
            vec![(PcodeOpcode::IntAdd, Some(sp()), vec![sp(), reg(0x28, 4)])],
        ),
        ops_at(0x1000c, vec![(PcodeOpcode::Copy, Some(r1()), vec![sp()])]),
        ops_at(
            0x10010,
            vec![(PcodeOpcode::IntAdd, Some(r0()), vec![r1(), cst(4, 4)])],
        ),
        ops_at(0x10014, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])]),
    ]);
    assert!(
        !rendered.contains("&local"),
        "an untracked stack pointer names no slot: {rendered}"
    );
}

/// `mov ebp, esp` sets the frame register; it is no address value, so it is
/// not lowered as `&local` even where a slot sits at the stack pointer.
#[test]
fn a_copy_of_the_stack_pointer_into_the_frame_register_is_not_a_local_address() {
    let rendered = render_single_block(vec![
        push(0x401000, reg(0x4, 4), 0x41600),
        load_esp(0x401001, eax(), 8),
        store_esp(0x401005, 0, eax()),
        ops_at(
            0x401008,
            vec![(PcodeOpcode::Copy, Some(ebp()), vec![esp()])],
        ),
        ops_at(
            0x40100a,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![ebp()])],
        ),
        double_and_return(0x40100d),
    ]);
    assert!(
        !rendered.contains("&local"),
        "the frame register is no address: {rendered}"
    );
}

/// `sub esp, 8; mov [esp+4], edx; mov eax, ecx; mov [esp], eax; push fmt;
/// call f; add esp, 12`: a staged store with another instruction between it
/// and the pushed slots still names its slot. `f(fmt, a, b)`.
#[test]
fn staged_stores_split_by_other_ops_above_a_push_are_all_arguments() {
    let mut blocks = vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
    ];
    blocks.extend(vec![
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        store_esp(0x401003, 4, reg(0x8, 4)),
        ops_at(
            0x401007,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![reg(0x4, 4)])],
        ),
        store_esp(0x401009, 0, eax()),
        push(0x40100c, cst(0x402000, 4), 0x88900),
        call(0x401011, 5, 0x401100),
        release_stack(0x401016, 12),
        double_and_return(0x401019),
    ]);
    let rendered = render_single_block(blocks);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(4202496, param_1, param_2)"),
        "all three slots: {rendered}"
    );
}

/// `sub esp, 8; mov [esp], ecx; mov [esp+4], edx; push fmt; call f; add esp,
/// 12`: staged stores written in ascending order, then a push.
#[test]
fn ascending_staged_stores_below_a_push_are_all_arguments() {
    let mut blocks = vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
    ];
    blocks.extend(vec![
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 4, reg(0x8, 4)),
        push(0x40100c, cst(0x402000, 4), 0x88900),
        call(0x401011, 5, 0x401100),
        release_stack(0x401016, 12),
        double_and_return(0x401019),
    ]);
    let rendered = render_single_block(blocks);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(4202496, param_1, param_2)"),
        "all three slots: {rendered}"
    );
}

/// `sub esp, 12; mov [esp], a; mov [esp+8], b; call f`: slot 1 is never
/// written, so the argument list stops at slot 0 and the store to slot 2 is
/// not one recovery emits. A store recovery does not emit stays printed.
#[test]
fn a_staged_store_past_an_unwritten_slot_is_not_hidden() {
    let mut blocks = vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
    ];
    blocks.extend(vec![
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(12, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 8, reg(0x8, 4)),
        call(0x40100b, 5, 0x401100),
        load_esp(0x401010, eax(), 8),
        release_stack(0x401014, 12),
        double_and_return(0x401017),
    ]);
    let rendered = render_single_block(blocks);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    // The slot is read after the call, so its store is observable: it is an
    // argument or it stays printed, never dropped.
    assert!(
        call.contains("param_2")
            || rendered.contains("= param_2;")
            || rendered.contains("return param_2 << 1"),
        "the store to slot 2 is an argument or its value still reaches the reload: {rendered}"
    );
}

/// `sub esp, 8; mov [esp], ecx; mov [esp+4], edx; mov eax, esp; add eax, 4;
/// push eax; call f; add esp, 4; mov eax, [esp+4]`: the argument is the
/// address of the word `4` bytes above the stack pointer, a byte offset.
#[test]
fn a_constant_added_to_a_stack_pointer_copy_is_a_byte_offset() {
    let rendered = render_single_block(vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 4, reg(0x8, 4)),
        ops_at(
            0x401009,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
        ),
        ops_at(
            0x40100b,
            vec![(PcodeOpcode::IntAdd, Some(eax()), vec![eax(), cst(4, 4)])],
        ),
        push(0x40100e, eax(), 0x41800),
        call(0x40100f, 5, 0x401100),
        release_stack(0x401014, 4),
        load_esp(0x401017, eax(), 4),
        release_stack(0x40101b, 8),
        double_and_return(0x40101e),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(&local_4)") || call.contains("(uint8_t *)"),
        "a byte offset, not an element count: {rendered}"
    );
    assert!(!call.contains("&local_8 + 4"), "{rendered}");
}

/// `mov eax, esp` after a call: the callee may have popped its own arguments
/// (stdcall `ret n`) or moved `esp` by an amount the call does not show, and
/// the per-site table counts none of it, so the copy names no slot.
#[test]
fn a_copy_of_the_stack_pointer_after_a_call_is_not_a_local_address() {
    let rendered = render_single_block(vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(8, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 4, reg(0x8, 4)),
        call(0x401009, 5, 0x401200),
        ops_at(
            0x40100e,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
        ),
        push(0x401010, eax(), 0x41800),
        call(0x401011, 5, 0x401100),
        release_stack(0x401016, 4),
        load_esp(0x401019, eax(), 0),
        release_stack(0x40101d, 8),
        double_and_return(0x401020),
    ]);
    assert!(
        !rendered.contains("&local"),
        "the stack pointer after a call is not known: {rendered}"
    );
}

/// The same copy in a block after the entry block: the per-site table covers
/// the entry block only, so a later block's `esp` offset is a guess.
#[test]
fn a_copy_of_the_stack_pointer_outside_the_entry_block_is_not_a_local_address() {
    let mut func = PcodeFunction {
        blocks: vec![
            block(
                0,
                vec![
                    load_esp(0x400ff0, reg(0x4, 4), 4),
                    load_esp(0x400ff4, reg(0x8, 4), 8),
                    push(0x401000, reg(0x4, 4), 0x41600),
                    push(0x401001, reg(0x8, 4), 0x41700),
                    ops_at(
                        0x401002,
                        vec![(PcodeOpcode::Branch, None, vec![cst(0x401010, 4)])],
                    ),
                ],
            ),
            block(
                1,
                vec![
                    ops_at(
                        0x401010,
                        vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
                    ),
                    push(0x401012, eax(), 0x41800),
                    call(0x401013, 5, 0x401100),
                    release_stack(0x401018, 12),
                    double_and_return(0x40101b),
                ],
            ),
        ],
    };
    func.blocks[0].successors = vec![1];
    for (seq, op) in func
        .blocks
        .iter_mut()
        .flat_map(|b| b.ops.iter_mut())
        .enumerate()
    {
        op.seq_num = seq as u32;
    }
    let rendered = render(&func);
    assert!(
        !rendered.contains("&local"),
        "a later block's stack pointer is not tracked: {rendered}"
    );
}

/// `mov eax, esp; add eax, 12; add eax, -4; push eax`: the constants add up
/// to one byte offset (`esp + 8`), however many instructions they take.
#[test]
fn a_chain_of_constants_added_to_a_stack_pointer_copy_is_one_byte_offset() {
    let rendered = render_single_block(vec![
        load_esp(0x400ff0, reg(0x4, 4), 4),
        load_esp(0x400ff4, reg(0x8, 4), 8),
        ops_at(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp()), vec![esp(), cst(12, 4)])],
        ),
        store_esp(0x401003, 0, reg(0x4, 4)),
        store_esp(0x401006, 4, reg(0x8, 4)),
        store_esp(0x401009, 8, reg(0x8, 4)),
        ops_at(
            0x40100c,
            vec![(PcodeOpcode::Copy, Some(eax()), vec![esp()])],
        ),
        ops_at(
            0x40100e,
            vec![(PcodeOpcode::IntAdd, Some(eax()), vec![eax(), cst(12, 4)])],
        ),
        ops_at(
            0x401011,
            vec![(PcodeOpcode::IntAdd, Some(eax()), vec![eax(), cst(-4, 4)])],
        ),
        push(0x401014, eax(), 0x41800),
        call(0x401015, 5, 0x401100),
        release_stack(0x40101a, 4),
        load_esp(0x40101d, eax(), 8),
        release_stack(0x401021, 12),
        double_and_return(0x401024),
    ]);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("(&local_4)"),
        "esp + 8 is the third slot, `&local_4`: {rendered}"
    );
}
