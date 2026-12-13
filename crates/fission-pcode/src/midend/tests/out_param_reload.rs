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
