//! Shapes where every direct caller ignores the result, yet dropping the
//! return would be wrong. Each image is synthesized here; a control with the
//! hazard removed is still inferred.

use super::super::{
    build_nir_type_context, decode_direct_callee_cached,
    refine_nir_type_context_with_callee_effect_summaries, sanitize_nir_symbol_name,
};
use super::{
    CallerReturnStatus, internal_function_caller_return_status, internal_function_result_unobserved,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;

const TEXT: u64 = 0x40_1000;
const DATA: u64 = 0x40_2000;
const SLOT: u64 = 0x20;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// The address of the `index`th function of an [`image`].
fn at(index: u64) -> u64 {
    TEXT + index * SLOT
}

/// A static ELF64 executable with one local `STT_FUNC` symbol per body, the
/// bodies `SLOT` bytes apart, and a writable `.data` holding `data`.
fn image(machine: u16, bodies: &[Vec<u8>], data: &[u8]) -> LoadedBinary {
    let names: Vec<String> = (0..bodies.len()).map(|index| format!("f{index}")).collect();
    named_image(machine, &names, bodies, data)
}

/// An [`image`] whose `index`th symbol is `names[index]`.
fn named_image(machine: u16, names: &[String], bodies: &[Vec<u8>], data: &[u8]) -> LoadedBinary {
    const TEXT_OFFSET: u64 = 0x1000;
    const DATA_OFFSET: u64 = 0x2000;
    // `int3`, or `nop` words.
    let padding: &[u8] = if machine == EM_X86_64 {
        &[0xcc]
    } else {
        &[0x1f, 0x20, 0x03, 0xd5]
    };
    let mut text: Vec<u8> = padding
        .iter()
        .copied()
        .cycle()
        .take(bodies.len() * SLOT as usize)
        .collect();
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24];
    for (index, body) in bodies.iter().enumerate() {
        let start = index * SLOT as usize;
        text[start..start + body.len()].copy_from_slice(body);
        symtab.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        symtab.extend_from_slice(&[0x02, 0]); // STB_LOCAL STT_FUNC
        symtab.extend_from_slice(&1u16.to_le_bytes()); // .text
        symtab.extend_from_slice(&at(index as u64).to_le_bytes());
        symtab.extend_from_slice(&(body.len() as u64).to_le_bytes());
        strtab.extend_from_slice(names[index].as_bytes());
        strtab.push(0);
    }
    let shstrtab: &[u8] = b"\0.text\0.data\0.symtab\0.strtab\0.shstrtab\0";

    let mut file = vec![0u8; DATA_OFFSET as usize];
    file[TEXT_OFFSET as usize..TEXT_OFFSET as usize + text.len()].copy_from_slice(&text);
    let append = |file: &mut Vec<u8>, bytes: &[u8]| {
        let offset = file.len() as u64;
        file.extend_from_slice(bytes);
        while file.len() % 8 != 0 {
            file.push(0);
        }
        offset
    };
    let data_offset = append(&mut file, data);
    let symtab_offset = append(&mut file, &symtab);
    let strtab_offset = append(&mut file, &strtab);
    let shstrtab_offset = append(&mut file, shstrtab);

    // name, type, flags, address, offset, size, link, info, entry size
    let sections: [[u64; 9]; 6] = [
        [0; 9],
        [1, 1, 6, TEXT, TEXT_OFFSET, text.len() as u64, 0, 0, 0],
        [7, 1, 3, DATA, data_offset, data.len() as u64, 0, 0, 0],
        [
            13,
            2,
            0,
            0,
            symtab_offset,
            symtab.len() as u64,
            4,
            bodies.len() as u64 + 1,
            24,
        ],
        [21, 3, 0, 0, strtab_offset, strtab.len() as u64, 0, 0, 0],
        [29, 3, 0, 0, shstrtab_offset, shstrtab.len() as u64, 0, 0, 0],
    ];
    let section_offset = file.len() as u64;
    for [name, kind, flags, address, offset, size, link, info, entry] in sections {
        file.extend_from_slice(&(name as u32).to_le_bytes());
        file.extend_from_slice(&(kind as u32).to_le_bytes());
        for word in [flags, address, offset, size] {
            file.extend_from_slice(&word.to_le_bytes());
        }
        file.extend_from_slice(&(link as u32).to_le_bytes());
        file.extend_from_slice(&(info as u32).to_le_bytes());
        file.extend_from_slice(&1u64.to_le_bytes());
        file.extend_from_slice(&entry.to_le_bytes());
    }

    file[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
    let mut put = |offset: usize, bytes: &[u8]| {
        file[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    put(16, &2u16.to_le_bytes()); // ET_EXEC
    put(18, &machine.to_le_bytes());
    put(20, &1u32.to_le_bytes());
    put(24, &at(bodies.len() as u64 - 1).to_le_bytes()); // entry
    put(32, &64u64.to_le_bytes()); // program headers
    put(40, &section_offset.to_le_bytes());
    put(52, &64u16.to_le_bytes());
    put(54, &56u16.to_le_bytes());
    put(56, &2u16.to_le_bytes());
    put(58, &64u16.to_le_bytes());
    put(60, &(sections.len() as u16).to_le_bytes());
    put(62, &5u16.to_le_bytes());
    for (header, (flags, offset, address, size)) in [
        (5u32, TEXT_OFFSET, TEXT, text.len() as u64),
        (6, data_offset, DATA, data.len() as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let base = 64 + header * 56;
        put(base, &1u32.to_le_bytes()); // PT_LOAD
        put(base + 4, &flags.to_le_bytes());
        for (field, value) in [offset, address, address, size, size]
            .into_iter()
            .enumerate()
        {
            put(base + 8 + field * 8, &value.to_le_bytes());
        }
    }
    LoadedBinary::from_bytes(file, format!("synthetic-{machine}")).expect("parse synthetic ELF")
}

/// x86-64 code, assembled front to back so relative operands can be resolved.
struct Asm {
    start: u64,
    code: Vec<u8>,
}

impl Asm {
    fn new(index: u64) -> Self {
        Self {
            start: at(index),
            code: Vec::new(),
        }
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.code.extend_from_slice(bytes);
        self
    }

    /// An instruction whose last four bytes reach `target` from the next one.
    fn relative(mut self, opcode: &[u8], target: u64) -> Self {
        self.code.extend_from_slice(opcode);
        let next = self.start + self.code.len() as u64 + 4;
        let delta = (target as i64 - next as i64) as i32;
        self.code.extend_from_slice(&delta.to_le_bytes());
        self
    }

    fn call(self, index: u64) -> Self {
        self.relative(&[0xe8], at(index))
    }

    /// `mov eax, 0; ret`. (`xor eax, eax` reads `EAX` in p-code, which this
    /// proof counts as reading the result.)
    fn return_zero(self) -> Vec<u8> {
        self.raw(&[0xb8, 0, 0, 0, 0, 0xc3]).code
    }

    fn ret(self) -> Vec<u8> {
        self.raw(&[0xc3]).code
    }

    /// `jmp .`: a caller that never returns forwards nothing.
    fn halt(self) -> Vec<u8> {
        self.raw(&[0xeb, 0xfe]).code
    }

    /// `mov eax, [DATA + 0x10]`
    fn load_global(self) -> Self {
        self.relative(&[0x8b, 0x05], DATA + 0x10)
    }
}

/// `mov eax, 7; ret`
fn return_seven(index: u64) -> Vec<u8> {
    Asm::new(index).raw(&[0xb8, 7, 0, 0, 0]).ret()
}

/// `inc dword [DATA + 0x14]; ret`: leaves every return register alone.
fn count(index: u64) -> Vec<u8> {
    Asm::new(index).relative(&[0xff, 0x05], DATA + 0x14).ret()
}

/// `mov [DATA + 0x10], edi`
fn store_argument(asm: Asm) -> Asm {
    asm.relative(&[0x89, 0x3d], DATA + 0x10)
}

/// `f0` stores its argument, `f1` calls it and ignores whatever it left.
fn setter_and_caller() -> Vec<Vec<u8>> {
    vec![
        store_argument(Asm::new(0)).ret(),
        Asm::new(1).call(0).return_zero(),
    ]
}

#[test]
fn a_discarded_result_of_a_plain_x86_64_function_is_unobserved() {
    let binary = image(EM_X86_64, &setter_and_caller(), &[0; 32]);
    assert!(internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn an_address_held_in_unaligned_data_blocks_the_inference() {
    let mut data = [0; 32];
    data[3..11].copy_from_slice(&at(0).to_le_bytes());
    let binary = image(EM_X86_64, &setter_and_caller(), &data);
    assert!(!internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn an_address_held_as_a_table_offset_blocks_the_inference() {
    let mut data = [0; 32];
    data[..4].copy_from_slice(&((at(0) as i64 - DATA as i64) as i32).to_le_bytes());
    let bodies = vec![
        store_argument(Asm::new(0)).ret(),
        // lea rax, [rip + table]
        Asm::new(1)
            .relative(&[0x48, 0x8d, 0x05], DATA)
            .call(0)
            .return_zero(),
    ];
    let binary = image(EM_X86_64, &bodies, &data);
    assert!(!internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn nothing_is_inferred_where_an_address_is_formed_in_pieces() {
    let words = |words: &[u32]| {
        words
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let bl =
        |from: u64, to: u64| 0x9400_0000 | (((to as i64 - from as i64) / 4) as u32 & 0x3ff_ffff);
    let bodies = vec![
        // `f1` must not start the page, or `adrp` alone would name it.
        words(&[0xd65f_03c0]), // ret
        words(&[0xd65f_03c0]), // ret
        words(&[
            0x9000_0000, // adrp x0, f1
            0x9100_8000, // add x0, x0, :lo12:f1
            bl(at(2) + 8, at(1)),
            0xd280_0000, // mov x0, #0
            0xd65f_03c0, // ret
        ]),
    ];
    let binary = image(EM_AARCH64, &bodies, &[0; 32]);
    assert!(!internal_function_result_unobserved(&binary, at(1)));
}

#[test]
fn a_caller_reading_rdx_observes_the_high_half_of_a_pair() {
    // mov edx, 7; mov eax, 0; ret
    let pair = Asm::new(0).raw(&[0xba, 7, 0, 0, 0]).return_zero();
    let reads_rdx = vec![
        pair.clone(),
        // call f0; mov [rip + g], rdx
        Asm::new(1)
            .call(0)
            .relative(&[0x48, 0x89, 0x15], DATA + 0x10)
            .return_zero(),
    ];
    let binary = image(EM_X86_64, &reads_rdx, &[0; 32]);
    assert!(!internal_function_result_unobserved(&binary, at(0)));

    // call f0; mov edx, 0
    let ignores_both = vec![
        pair,
        Asm::new(1).call(0).raw(&[0xba, 0, 0, 0, 0]).return_zero(),
    ];
    let binary = image(EM_X86_64, &ignores_both, &[0; 32]);
    assert!(internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn a_returned_global_read_is_not_dropped() {
    let bodies = vec![
        // mov eax, [rip + g]; ret
        Asm::new(0).relative(&[0x8b, 0x05], DATA + 0x10).ret(),
        Asm::new(1).call(0).return_zero(),
    ];
    let binary = image(EM_X86_64, &bodies, &[0; 32]);
    assert!(!internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn a_global_read_overwritten_by_self_xor_is_not_kept_as_a_read() {
    let bodies = vec![
        // mov eax, [rip + g]; xor eax, eax; ret
        Asm::new(0)
            .relative(&[0x8b, 0x05], DATA + 0x10)
            .raw(&[0x31, 0xc0])
            .ret(),
        Asm::new(1).call(0).return_zero(),
    ];
    let binary = image(EM_X86_64, &bodies, &[0; 32]);
    assert!(internal_function_result_unobserved(&binary, at(0)));
}

#[test]
fn a_tail_jump_can_leave_a_result_in_any_return_register() {
    let bodies = vec![
        // f0: store the argument, then jmp f3
        store_argument(Asm::new(0)).relative(&[0xe9], at(3)).code,
        Asm::new(1).call(0).return_zero(),
        // f2: call f1; movsd [rip + g], xmm0
        Asm::new(2)
            .call(1)
            .relative(&[0xf2, 0x0f, 0x11, 0x05], DATA + 0x18)
            .return_zero(),
        // f3: cvtsi2sd xmm0, edi
        Asm::new(3).raw(&[0xf2, 0x0f, 0x2a, 0xc7]).ret(),
    ];
    let binary = image(EM_X86_64, &bodies, &[0; 32]);
    assert!(!internal_function_result_unobserved(&binary, at(0)));
}

/// `int r = f0(); f1(); g = r;`: with `-fipa-ra` the compiler keeps `r` in
/// `EAX` across the call to `f1` when it knows `f1` leaves `RAX` alone.
#[test]
fn a_call_that_leaves_rax_alone_keeps_the_result_live() {
    let unobserved = |second: Vec<u8>, third: Vec<u8>| {
        let bodies = vec![
            return_seven(0),
            second,
            third,
            // call f0; call f1; mov [rip + g], eax; jmp .
            Asm::new(3)
                .call(0)
                .call(1)
                .relative(&[0x89, 0x05], DATA + 0x10)
                .halt(),
        ];
        let binary = image(EM_X86_64, &bodies, &[0; 32]);
        internal_function_result_unobserved(&binary, at(0))
    };
    let zero = |index| Asm::new(index).return_zero();
    let pass_on = || Asm::new(1).call(2).ret();

    assert!(!unobserved(count(1), zero(2)));
    assert!(unobserved(zero(1), zero(2)));
    // The same one call further down.
    assert!(!unobserved(pass_on(), count(2)));
    assert!(unobserved(pass_on(), zero(2)));
    // A callee that only calls itself is shown to write nothing.
    assert!(!unobserved(Asm::new(1).call(1).ret(), zero(2)));
}

/// `call f0; call __x86_indirect_thunk_rax`: the second call is direct and its
/// body reads `RAX`, the pointer `f0` returned.
#[test]
fn a_call_that_reads_rax_observes_the_result() {
    let unobserved = |second: Vec<u8>| {
        let bodies = vec![return_seven(0), second, Asm::new(2).call(0).call(1).halt()];
        let binary = image(EM_X86_64, &bodies, &[0; 32]);
        internal_function_result_unobserved(&binary, at(0))
    };
    // call 1f; int3; 1: mov [rsp], rax; ret
    let thunk = Asm::new(1)
        .raw(&[0xe8, 1, 0, 0, 0, 0xcc, 0x48, 0x89, 0x04, 0x24])
        .ret();

    assert!(!unobserved(thunk));
    assert!(unobserved(Asm::new(1).return_zero()));
}

/// `int f0(void) { int r = g; f1(); return r; }`: the load is still the result
/// after a call that leaves `RAX` alone, and dropping the return drops it.
#[test]
fn a_loaded_value_kept_across_a_call_is_not_dropped() {
    let unobserved = |second: Vec<u8>| {
        let bodies = vec![
            Asm::new(0).load_global().call(1).ret(),
            second,
            Asm::new(2).call(0).halt(),
        ];
        let binary = image(EM_X86_64, &bodies, &[0; 32]);
        internal_function_result_unobserved(&binary, at(0))
    };

    assert!(!unobserved(count(1)));
    assert!(unobserved(Asm::new(1).return_zero()));
}

/// With `-mfunction-return=thunk` a body ends in `jmp __x86_return_thunk`.
#[test]
fn a_tail_jump_does_not_drop_a_loaded_value() {
    let unobserved = |first: Vec<u8>| {
        let bodies = vec![first, Asm::new(1).ret(), Asm::new(2).call(0).halt()];
        let binary = image(EM_X86_64, &bodies, &[0; 32]);
        internal_function_result_unobserved(&binary, at(0))
    };
    let to_thunk = |asm: Asm| asm.relative(&[0xe9], at(1)).code;

    assert!(!unobserved(to_thunk(Asm::new(0).load_global())));
    assert!(unobserved(to_thunk(Asm::new(0).raw(&[0xb8, 7, 0, 0, 0]))));
}

/// Call sites read a prototype by name, and `emit(int)` and `emit(long)` are
/// both `emit`: what one body shows must not be said of the other.
#[test]
fn a_void_result_is_not_recorded_under_a_shared_name() {
    let outcome = |second_name: &str| {
        let names = ["_ZL4emiti", second_name, "_ZL3runi"].map(String::from);
        let bodies = vec![
            store_argument(Asm::new(0)).ret(),
            // mov eax, edi; ret
            Asm::new(1).raw(&[0x89, 0xf8]).ret(),
            // call emit(int); call emit(long); mov [rip + g], eax; jmp .
            Asm::new(2)
                .call(0)
                .call(1)
                .relative(&[0x89, 0x05], DATA + 0x14)
                .halt(),
        ];
        let binary = named_image(EM_X86_64, &names, &bodies, &[0; 32]);
        let name =
            |index| sanitize_nir_symbol_name(&binary.function_at_exact(at(index)).unwrap().name);
        assert_eq!(name(0), "emit");
        // The body alone proves it either way.
        assert!(internal_function_result_unobserved(&binary, at(0)));

        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let definition = build_nir_type_context(&binary, &facts, at(0))
            .function_hints
            .and_then(|hints| hints.return_type_name);
        let mut caller = build_nir_type_context(&binary, &facts, at(2));
        let pcode = decode_direct_callee_cached(&binary, at(2), "run")
            .expect("decode the caller")
            .pcode;
        refine_nir_type_context_with_callee_effect_summaries(&binary, &pcode, &mut caller);
        let at_call_sites = caller
            .call_prototype_summaries
            .get("emit")
            .is_some_and(|summary| summary.returns_void);
        (name(1), definition, at_call_sites)
    };

    assert_eq!(outcome("_ZL4emitl"), ("emit".to_string(), None, false));
    assert_eq!(
        outcome("_ZL5otherl"),
        ("other".to_string(), Some("void".to_string()), true)
    );
}

#[test]
fn caller_return_status_reports_observed_when_caller_reads_return_register() {
    let bodies = vec![
        return_seven(0),
        Asm::new(1)
            .call(0)
            .relative(&[0x89, 0x05], DATA + 0x10)
            .halt(),
        Asm::new(2).call(0).halt(),
    ];
    let binary = image(EM_X86_64, &bodies, &[0; 32]);
    assert_eq!(
        internal_function_caller_return_status(&binary, at(0)),
        CallerReturnStatus::Observed
    );

    let unobserved_bodies = vec![return_seven(0), Asm::new(1).call(0).halt()];
    let unobserved_binary = image(EM_X86_64, &unobserved_bodies, &[0; 32]);
    assert_eq!(
        internal_function_caller_return_status(&unobserved_binary, at(0)),
        CallerReturnStatus::Unobserved
    );
}
