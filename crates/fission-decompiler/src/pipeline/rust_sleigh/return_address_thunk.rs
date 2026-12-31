//! Calls to a thunk whose only effect is to leave its return address in a
//! register.
//!
//! GCC's i386 position-independent code reads the program counter through one
//! (`__x86.get_pc_thunk.*`: `mov ebx,[esp]; ret`). The call's return address is
//! a link-time constant, so the call is a register assignment, not a call the
//! source made. The thunk is recognized by its lifted p-code, never by name: a
//! stripped one folds too.
//!
//! What the code does with that constant is reach its globals, and
//! [`resolve_base_addresses`] writes those addresses out with the call.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{NirRenderOptions, PcodeFunction};
use fission_loader::loader::LoadedBinary;
use fission_pcode::optimizer::passes::{CallRegisters, resolve_base_addresses};
use fission_pcode::space::{is_register_space_id, is_unique_space_id};
use fission_pcode::{PcodeOp, PcodeOpcode, Varnode};

/// A thunk is at most this many bytes and instructions; a longer callee is not
/// decoded to its `ret` and so is no thunk.
const THUNK_BYTES: usize = 16;
const THUNK_INSTRUCTIONS: usize = 4;

/// A function with its return-address calls replaced by assignments, and the
/// addresses computed from them by constants.
pub struct FoldedReturnAddressCalls {
    pub function: PcodeFunction,
    /// Each replaced call instruction, with the addresses of the thunk's own
    /// instructions: all the code the call runs.
    pub calls: BTreeMap<u64, BTreeSet<u64>>,
}

/// The rule the decompiler renders `pcode` by, for a caller that has to agree
/// with it about which call instructions are calls of the function. `None`
/// when `pcode` makes no such call.
pub fn return_address_calls(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
) -> Option<FoldedReturnAddressCalls> {
    if !has_direct_call(pcode) {
        return None;
    }
    let mut options = crate::seed_nir_render_options(binary);
    super::apply_spec_overrides(binary, &mut options);
    fold_return_address_calls(binary, pcode, &options)
}

/// Replace each `sp -= ptr_size; *[sp] = ret_addr; call thunk` in `pcode` with
/// `dst_reg = ret_addr`, and what is computed from it with its value. `None`
/// when no call folded.
pub(super) fn fold_return_address_calls(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    options: &NirRenderOptions,
) -> Option<FoldedReturnAddressCalls> {
    let stack = StackPointer {
        offset: options.cspec_stack_pointer_offset?,
        size: options.pointer_size,
    };
    if stack.size == 0 || !has_direct_call(pcode) {
        return None;
    }

    let mut thunks: HashMap<u64, Option<Thunk>> = HashMap::new();
    let mut calls = BTreeMap::new();
    let mut assignments = Vec::new();
    for (block_index, block) in pcode.blocks.iter().enumerate() {
        for (call_index, call) in block.ops.iter().enumerate() {
            let Some((target, return_address)) =
                pushed_return_address(&block.ops[..=call_index], &stack)
            else {
                continue;
            };
            let Some(thunk) = thunks
                .entry(target)
                .or_insert_with(|| thunk_at(binary, target, &stack))
            else {
                continue;
            };
            calls.insert(call.address, thunk.instructions.clone());
            assignments.push((
                block_index,
                call_index,
                PcodeOp {
                    seq_num: call.seq_num,
                    address: call.address,
                    opcode: PcodeOpcode::Copy,
                    output: Some(thunk.destination.clone()),
                    inputs: vec![Varnode::constant(return_address as i64, stack.size)],
                    asm_mnemonic: None,
                },
            ));
        }
    }
    if assignments.is_empty() {
        return None;
    }
    let mut function = pcode.clone();
    // Last first: a replacement shortens the ops after it.
    for (block_index, call_index, assignment) in assignments.into_iter().rev() {
        function.blocks[block_index]
            .ops
            .splice(call_index - 2..=call_index, [assignment]);
    }
    let registers = CallRegisters {
        preserved: &options.cspec_unaffected_offsets,
        result: options
            .cspec_return_offset
            .map(|offset| (offset, options.pointer_size)),
    };
    resolve_base_addresses(
        &mut function,
        &calls.keys().copied().collect(),
        registers,
        &|address| options.is_mapped_global(address),
    );
    Some(FoldedReturnAddressCalls { function, calls })
}

fn has_direct_call(pcode: &PcodeFunction) -> bool {
    pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .any(|op| direct_call_target(op).is_some())
}

fn direct_call_target(op: &PcodeOp) -> Option<u64> {
    let target = op.inputs.first()?;
    (op.opcode == PcodeOpcode::Call
        && !target.is_constant
        && target.space_id == 3
        && target.offset != 0)
        .then_some(target.offset)
}

struct StackPointer {
    offset: u64,
    size: u32,
}

impl StackPointer {
    fn is(&self, vn: &Varnode) -> bool {
        !vn.is_constant
            && is_register_space_id(vn.space_id)
            && vn.offset == self.offset
            && vn.size == self.size
    }

    /// `sp = sp <opcode> ptr_size`.
    fn moves(&self, op: &PcodeOp, opcode: PcodeOpcode) -> bool {
        op.opcode == opcode
            && op.output.as_ref().is_some_and(|out| self.is(out))
            && op.inputs.first().is_some_and(|sp| self.is(sp))
            && op.inputs.get(1).is_some_and(|step| {
                step.is_constant && step.constant_val as u64 == u64::from(self.size)
            })
    }

    /// `out = *[sp]`, with its output.
    fn load<'a>(&self, op: &'a PcodeOp) -> Option<&'a Varnode> {
        (op.opcode == PcodeOpcode::Load && op.inputs.get(1).is_some_and(|sp| self.is(sp)))
            .then_some(op.output.as_ref())?
    }
}

/// The target and return address of a direct call that ends `ops`, when the
/// same instruction pushed that address.
fn pushed_return_address(ops: &[PcodeOp], stack: &StackPointer) -> Option<(u64, u64)> {
    let [.., sub, store, call] = ops else {
        return None;
    };
    let target = direct_call_target(call)?;
    if sub.address != call.address
        || store.address != call.address
        || !stack.moves(sub, PcodeOpcode::IntSub)
        || store.opcode != PcodeOpcode::Store
        || !store.inputs.get(1).is_some_and(|sp| stack.is(sp))
    {
        return None;
    }
    let pushed = store.inputs.get(2).filter(|value| value.is_constant)?;
    let return_address = pushed.constant_val as u64;
    (return_address > call.address && return_address - call.address <= 16)
        .then_some((target, return_address))
}

struct Thunk {
    destination: Varnode,
    instructions: BTreeSet<u64>,
}

fn thunk_at(binary: &LoadedBinary, target: u64, stack: &StackPointer) -> Option<Thunk> {
    if binary
        .function_at_exact(target)
        .is_some_and(|function| function.size > THUNK_BYTES as u64)
    {
        return None;
    }
    let (callee, _) = super::decode::decode_rust_sleigh_pcode_without_userops(
        binary,
        "thunk_probe",
        target,
        THUNK_BYTES,
        THUNK_INSTRUCTIONS,
        false,
        false,
        None,
    )
    .ok()?;
    let destination = thunk_destination(&callee, stack)?;
    // An instruction with no p-code (`endbr64`) can come first.
    let instructions = callee.blocks[0]
        .ops
        .iter()
        .map(|op| op.address)
        .chain([target])
        .collect();
    Some(Thunk {
        destination,
        instructions,
    })
}

/// The register `callee` loads its return address into, when that and the
/// return are everything it does.
fn thunk_destination(callee: &PcodeFunction, stack: &StackPointer) -> Option<Varnode> {
    let [block] = callee.blocks.as_slice() else {
        return None;
    };
    let (destination, ret) = match block.ops.as_slice() {
        // The load goes through a temporary on some register widths.
        [load, copy, ret @ ..]
            if copy.opcode == PcodeOpcode::Copy
                && stack.load(load).is_some_and(|loaded| {
                    is_unique_space_id(loaded.space_id)
                        && loaded.size == stack.size
                        && copy.inputs.first() == Some(loaded)
                }) =>
        {
            (copy.output.as_ref()?, ret)
        }
        [load, ret @ ..] => (stack.load(load)?, ret),
        [] => return None,
    };
    if destination.is_constant
        || !is_register_space_id(destination.space_id)
        || destination.size != stack.size
        || destination.offset == stack.offset
    {
        return None;
    }
    let [load_return, pop, ret] = ret else {
        return None;
    };
    let return_address = stack.load(load_return)?;
    (stack.moves(pop, PcodeOpcode::IntAdd)
        && ret.opcode == PcodeOpcode::Return
        && ret.inputs.first() == Some(return_address))
    .then(|| destination.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    const BASE: u64 = 0x1000;
    const THUNK: u64 = 0x1080;
    /// `mov eax,[esp]; ret`
    const GET_PC: &[u8] = &[0x8b, 0x04, 0x24, 0xc3];
    /// `mov eax,[eax+0x301b]`: `cnt`, from the return address.
    const LOAD_CNT: &[u8] = &[0x8b, 0x80, 0x1b, 0x30, 0x00, 0x00];
    /// `add eax,0x2ffb`: the global offset table, from the return address.
    const ADD_GOT: &[u8] = &[0x05, 0xfb, 0x2f, 0x00, 0x00];
    const RET: &[u8] = &[0xc3];

    /// An i386 image with symbols: `call 0x1080`, `body`, and `callee` at
    /// 0x1080.
    fn i386(body: &[&[u8]], callee: &[u8]) -> LoadedBinary {
        let mut code = vec![0xe8, 0x7b, 0x00, 0x00, 0x00];
        code.extend(body.concat());
        assert!(code.len() <= (THUNK - BASE) as usize);
        code.resize((THUNK - BASE) as usize, 0xcc);
        code.extend_from_slice(callee);
        let text_size = code.len() as u64;
        code.resize(0x200, 0);
        let section = |name: &str, address, size, offset, is_executable| SectionInfo {
            name: name.into(),
            virtual_address: address,
            virtual_size: size,
            file_offset: offset,
            file_size: size,
            is_executable,
            is_readable: true,
            is_writable: !is_executable,
        };
        LoadedBinaryBuilder::new("thunk.elf".into(), DataBuffer::Heap(code))
            .format("ELF")
            .is_64bit(false)
            .entry_point(BASE)
            .load_spec(fission_core::architecture::BinaryLoadSpec::new(
                "ELF",
                BASE,
                "x86:LE:32:default",
                "gcc",
                "test",
            ))
            .add_section(section(".text", BASE, text_size, 0, true))
            .add_section(section(".data", 0x4000, 0x100, 0x100, false))
            .add_global_symbol(0x4000, "_GLOBAL_OFFSET_TABLE_".into())
            .add_global_symbol(0x4014, "first".into())
            .add_global_symbol(0x401c, "last".into())
            .add_global_symbol(0x4020, "cnt".into())
            .build()
            .expect("i386 fixture")
    }

    fn fold(body: &[&[u8]], callee: &[u8]) -> Option<FoldedReturnAddressCalls> {
        let binary = i386(body, callee);
        let lifted = crate::lift_function_pcode(&binary, BASE).expect("lift");
        return_address_calls(&binary, &lifted.pcode)
    }

    #[test]
    fn a_call_of_a_return_address_thunk_becomes_an_assignment() {
        let folded = fold(&[LOAD_CNT, RET], GET_PC).expect("fold");
        assert_eq!(
            folded.calls,
            BTreeMap::from([(BASE, BTreeSet::from([THUNK, THUNK + 3]))])
        );
        let ops: Vec<_> = folded.function.blocks.iter().flat_map(|b| &b.ops).collect();
        assert!(ops.iter().all(|op| op.opcode != PcodeOpcode::Call));
        let [assignment] = ops
            .iter()
            .filter(|op| op.address == BASE)
            .collect::<Vec<_>>()[..]
        else {
            panic!("the call instruction is one op: {ops:?}");
        };
        assert_eq!(assignment.opcode, PcodeOpcode::Copy);
        assert_eq!(assignment.inputs[0].constant_val, 0x1005);
        // EAX.
        let eax = assignment.output.as_ref().expect("destination");
        assert_eq!((eax.offset, eax.size), (0, 4));
    }

    /// A callee that does anything else is a call the function makes.
    #[test]
    fn a_callee_that_does_more_is_not_a_thunk() {
        for (what, callee) in [
            ("loads an argument", &[0x8b, 0x44, 0x24, 0x04, 0xc3][..]),
            ("changes the value", &[0x8b, 0x04, 0x24, 0x40, 0xc3]),
            (
                "pops its caller's stack",
                &[0x8b, 0x04, 0x24, 0xc2, 0x04, 0x00],
            ),
            ("stores", &[0x89, 0x03, 0x8b, 0x04, 0x24, 0xc3]),
            ("only returns", &[0xc3]),
        ] {
            assert!(fold(&[LOAD_CNT, RET], callee).is_none(), "{what}");
        }
    }

    /// The statements of the decompiled body, one a line.
    fn printed(body: &[&[u8]], callee: &[u8]) -> Vec<String> {
        let config = crate::RustSleighDecompileConfig::cli_defaults();
        let binary = i386(body, callee);
        let code = crate::decompile_with_rust_sleigh(&binary, BASE, "f", &config, None, None)
            .expect("decompile")
            .code;
        let (_, body) = code.split_once("\n{\n").expect("body");
        body.lines().map(|line| line.trim().to_string()).collect()
    }

    /// The position of the one line that is `statement`.
    fn find(lines: &[String], statement: &str) -> usize {
        let found: Vec<_> = (0..lines.len())
            .filter(|&index| lines[index] == statement)
            .collect();
        let [index] = found[..] else {
            panic!("{statement}: {lines:#?}");
        };
        index
    }

    /// The printed body has the return address, and the call of any other
    /// callee stays.
    #[test]
    fn a_decompile_prints_the_return_address() {
        let code = printed(&[RET], GET_PC).join(" ");
        assert!(!code.contains("sub_1080"), "{code}");
        assert!(code.contains("4101") || code.contains("0x1005"), "{code}");

        let code = printed(&[RET], &[0x8b, 0x04, 0x24, 0x40, 0xc3]).join(" ");
        assert!(code.contains("sub_1080("), "{code}");
    }

    /// `t = cnt; cnt = last; last = t`: every access has the variable's name,
    /// so that none passes the store it has to come before.
    #[test]
    fn accesses_through_the_base_keep_their_order() {
        let lines = printed(
            &[
                ADD_GOT,
                &[0x8b, 0x90, 0x20, 0x00, 0x00, 0x00], // mov edx,[eax+0x20]
                &[0x8b, 0x88, 0x1c, 0x00, 0x00, 0x00], // mov ecx,[eax+0x1c]
                &[0x89, 0x90, 0x1c, 0x00, 0x00, 0x00], // mov [eax+0x1c],edx
                &[0x89, 0x88, 0x20, 0x00, 0x00, 0x00], // mov [eax+0x20],ecx
                RET,
            ],
            GET_PC,
        );
        let saved = find(&lines, "v1 = last;");
        assert_eq!(find(&lines, "last = cnt;"), saved + 1, "{lines:#?}");
        assert_eq!(find(&lines, "cnt = v1;"), saved + 2, "{lines:#?}");
    }

    /// `t = cnt; cnt = arg; return t`.
    #[test]
    fn a_load_through_the_base_does_not_pass_a_store() {
        let lines = printed(
            &[
                ADD_GOT,
                &[0x8b, 0x90, 0x20, 0x00, 0x00, 0x00], // mov edx,[eax+0x20]
                &[0x8b, 0x4c, 0x24, 0x04],             // mov ecx,[esp+4]
                &[0x89, 0x88, 0x20, 0x00, 0x00, 0x00], // mov [eax+0x20],ecx
                &[0x89, 0xd0],                         // mov eax,edx
                RET,
            ],
            GET_PC,
        );
        let read = find(&lines, "v1 = cnt;");
        assert_eq!(find(&lines, "cnt = a1;"), read + 1, "{lines:#?}");
        assert_eq!(find(&lines, "return v1;"), read + 2, "{lines:#?}");
    }

    /// `p = arg ? &first : &cnt; *p = other`.
    #[test]
    fn an_address_computed_from_the_base_is_one() {
        let lines = printed(
            &[
                ADD_GOT,
                &[0x8b, 0x4c, 0x24, 0x04],             // mov ecx,[esp+4]
                &[0x85, 0xc9],                         // test ecx,ecx
                &[0x8d, 0x90, 0x14, 0x00, 0x00, 0x00], // lea edx,[eax+0x14]
                &[0x8d, 0x80, 0x20, 0x00, 0x00, 0x00], // lea eax,[eax+0x20]
                &[0x0f, 0x45, 0xc2],                   // cmovne eax,edx
                &[0x8b, 0x54, 0x24, 0x08],             // mov edx,[esp+8]
                &[0x89, 0x10],                         // mov [eax],edx
                RET,
            ],
            GET_PC,
        );
        let code = lines.join(" ");
        assert!(code.contains("a1 ? &first : &cnt"), "{code}");
    }
}
