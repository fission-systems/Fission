use super::super::{decode_instruction_and_lift_tracked, decode_instruction_no_pcode, LiftReads};
use super::*;
use crate::packed_context::PackedContextOverride;
use crate::runtime::{DecodedInstruction, RuntimeExecutionDetails};
use fission_pcode_ir::PcodeOp;

fn frontend() -> CompiledFrontend {
    crate::compiler::compile_x86_64_frontend().unwrap()
}

/// Everything the two decode entry points give a caller for one window.
#[derive(Debug, PartialEq)]
struct Decoded {
    no_pcode: Result<DecodedInstruction, String>,
    no_pcode_read: usize,
    lift: Result<
        (
            DecodedInstruction,
            Vec<PcodeOp>,
            u64,
            RuntimeExecutionDetails,
        ),
        String,
    >,
    lift_read: (usize, bool),
}

fn decode(
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    context: Option<PackedContextOverride>,
) -> Decoded {
    let read = Cell::new(0);
    let no_pcode = decode_instruction_no_pcode(compiled, bytes, address, context, Some(&read))
        .map_err(|err| format!("{err:#}"));
    let reads = LiftReads::default();
    let lift = decode_instruction_and_lift_tracked(compiled, bytes, address, context, Some(&reads))
        .map_err(|err| format!("{err:#}"));
    Decoded {
        no_pcode,
        no_pcode_read: read.get(),
        lift,
        lift_read: (reads.end.get(), reads.window.get()),
    }
}

struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }

    fn register(&mut self) -> u8 {
        self.below(8) as u8
    }

    /// A ModRM byte naming two registers.
    fn registers(&mut self) -> u8 {
        0xc0 | self.register() << 3 | self.register()
    }

    /// One of a few values, so that encodings repeat.
    fn small(&mut self) -> u8 {
        [0x08, 0x10, 0x20, 0x7f][self.below(4) as usize]
    }
}

/// One x86-64 instruction, with its fields drawn from `rng`. The last six
/// kinds compute something from their own address.
fn instruction(rng: &mut Lcg) -> Vec<u8> {
    match rng.below(26) {
        0 => vec![0x90],
        1 => vec![0xc3],
        2 => vec![0xc9],
        3 => vec![0x50 + rng.register()],
        4 => vec![0x58 + rng.register()],
        5 => vec![0x48, 0x89, rng.registers()],
        6 => vec![0x89, rng.registers()],
        7 => vec![
            0x48,
            [0x01, 0x29, 0x31, 0x39, 0x85][rng.below(5) as usize],
            rng.registers(),
        ],
        8 => vec![0x48, 0x83, 0xc0 + rng.register(), rng.small()],
        9 => vec![0xb8 + rng.register(), rng.small(), 0, 0, 0],
        10 => vec![0x48, 0x8b, 0x45, rng.small()],
        11 => vec![0x48, 0x89, 0x45, rng.small()],
        12 => vec![0x48, 0x8b, 0x84, 0x24, rng.small(), 0, 0, 0],
        13 => vec![0x48, 0x8d, 0x44, 0x24, rng.small()],
        14 => vec![0x0f, 0xb6, rng.registers()],
        15 => vec![0x0f, 0xaf, rng.registers()],
        16 => vec![0x0f, 0x28, rng.registers()],
        17 => vec![0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        18 => vec![0xf3, 0x0f, 0x1e, 0xfa],
        19 => vec![0xff, 0xd0 + rng.register()],
        20 => vec![0xeb, rng.small()],
        21 => vec![0x74, rng.small()],
        22 => vec![0xe8, rng.small(), 0, 0, 0],
        23 => vec![0xe9, rng.small(), 0, 0, 0],
        24 => vec![0x48, 0x8b, 0x05, rng.small(), 0, 0, 0],
        _ => vec![0x48, 0x8d, 0x05, rng.small(), 0, 0, 0],
    }
}

/// `count` instructions end to end, with where each starts.
fn stream(seed: u64, count: usize) -> (Vec<u8>, Vec<usize>) {
    let mut rng = Lcg(seed);
    let mut bytes = Vec::new();
    let mut starts = Vec::new();
    for _ in 0..count {
        starts.push(bytes.len());
        bytes.extend(instruction(&mut rng));
    }
    (bytes, starts)
}

/// The windows a caller can pass for the instruction at `starts[index]`: to
/// the end of the stream as a sweep does, cut at the instruction's end, and
/// cut one byte past it.
fn windows<'a>(bytes: &'a [u8], starts: &[usize], index: usize) -> [&'a [u8]; 3] {
    let start = starts[index];
    let end = starts.get(index + 1).copied().unwrap_or(bytes.len());
    [
        &bytes[start..],
        &bytes[start..end],
        &bytes[start..(end + 1).min(bytes.len())],
    ]
}

#[test]
fn a_decode_handed_a_kept_binding_is_the_decode_without_sharing() {
    let shared = frontend();
    let reference = frontend();
    let (bytes, starts) = stream(0x5eed, 700);
    // The same bytes at three bases, the last one ending just under the top
    // of the address space, and then the first instructions at the very top,
    // where an instruction's end or a checked offset no longer fits.
    let top = u64::MAX - bytes.len() as u64;
    let mut placements = Vec::new();
    for base in [0x40_1000, 0x7fff_0000_2000, top] {
        placements.extend((0..starts.len()).map(|index| (index, base + starts[index] as u64)));
    }
    for below_top in 0..4 {
        placements.extend((0..64).map(|index| (index, u64::MAX - below_top)));
    }
    let mut compared = 0usize;
    for (index, address) in placements {
        for window in windows(&bytes, &starts, index) {
            let with = decode(&shared, window, address, None);
            let without = unshared(|| decode(&reference, window, address, None));
            assert_eq!(
                with, without,
                "window {window:02x?} at 0x{address:x} decodes differently when shared"
            );
            compared += 1;
        }
    }
    let bindings = of(&shared).unwrap();
    assert_eq!(compared, 7068);
    assert!(
        bindings.kept_count() >= 100 && bindings.shared_count() >= 6000,
        "the comparison must exercise kept bindings: kept {}, handed out {}",
        bindings.kept_count(),
        bindings.shared_count()
    );
    assert_eq!(
        of(&reference).unwrap().kept_count(),
        0,
        "the reference decodes without sharing"
    );
}

#[test]
fn a_binding_is_kept_the_second_time_its_bytes_are_bound() {
    let compiled = frontend();
    let bytes = [0x48, 0x89, 0xc8, 0x90, 0x90];
    let counts = || {
        let bindings = of(&compiled).unwrap();
        (bindings.kept_count(), bindings.shared_count())
    };
    let bind =
        |address| decode_instruction_no_pcode(&compiled, &bytes, address, None, None).unwrap();
    let first = bind(0x1000);
    assert_eq!(
        counts(),
        (0, 0),
        "most encodings occur once: one is not kept"
    );
    let second = bind(0x2000);
    assert_eq!(
        counts(),
        (1, 0),
        "the second bind of the same bytes is kept"
    );
    let third = bind(0x3000);
    assert_eq!(
        counts(),
        (1, 1),
        "the third decode is handed the kept binding"
    );
    for (decoded, address) in [(&first, 0x1000), (&second, 0x2000), (&third, 0x3000)] {
        assert_eq!((decoded.address, decoded.length), (address, 3));
        assert_eq!(decoded.mnemonic, first.mnemonic);
    }
}

#[test]
fn a_binding_that_read_its_address_is_never_kept() {
    let compiled = frontend();
    let relative: [&[u8]; 6] = [
        &[0xeb, 0x10],
        &[0x74, 0x10],
        &[0xe8, 0x10, 0, 0, 0],
        &[0xe9, 0x10, 0, 0, 0],
        &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0],
        &[0x48, 0x8d, 0x05, 0x10, 0, 0, 0],
    ];
    for bytes in relative {
        for address in [0x1000, 0x2000, 0x3000, 0x4000] {
            let reference = frontend();
            assert_eq!(
                decode(&compiled, bytes, address, None),
                unshared(|| decode(&reference, bytes, address, None)),
                "{bytes:02x?} at 0x{address:x}"
            );
        }
    }
    let bindings = of(&compiled).unwrap();
    assert_eq!(
        (bindings.kept_count(), bindings.shared_count()),
        (0, 0),
        "an instruction that computes from its address has a binding per address"
    );
    // The same number of decodes of an instruction that does not: kept.
    for address in [0x1000, 0x2000, 0x3000, 0x4000] {
        decode(&compiled, &[0x48, 0x89, 0xc8], address, None);
    }
    assert_eq!(bindings.kept_count(), 1);
    assert!(bindings.shared_count() >= 6);
}

#[test]
fn the_context_a_bind_starts_in_is_part_of_its_key() {
    let compiled = frontend();
    let reference = frontend();
    let field = compiled
        .language_layout
        .context_fields
        .iter()
        .find(|field| field.name == "opsize")
        .expect("the x86 context has an operand size field");
    let mut narrow = PackedContextOverride::default();
    narrow
        .set_bits(field.bit_offset, field.bit_width, 0)
        .unwrap();
    // `mov eax, imm32` in the default context; `mov ax, imm16` and what
    // follows it in a 16-bit operand size.
    let bytes = [0xb8, 0x11, 0x22, 0x33, 0x44, 0x90];
    for _ in 0..3 {
        decode(&compiled, &bytes, 0x1000, None);
    }
    assert_eq!(of(&compiled).unwrap().kept_count(), 1);
    let wide = decode(&compiled, &bytes, 0x1000, None);
    let in_narrow = decode(&compiled, &bytes, 0x1000, Some(narrow));
    assert_eq!(
        in_narrow,
        unshared(|| decode(&reference, &bytes, 0x1000, Some(narrow)))
    );
    assert_ne!(
        wide.no_pcode.unwrap().length,
        in_narrow.no_pcode.unwrap().length,
        "the two contexts must decode these bytes differently for this to test the key"
    );
}

#[test]
fn a_window_that_ends_inside_what_a_bind_read_is_bound_anew() {
    let compiled = frontend();
    let reference = frontend();
    // An instruction whose bind reads bytes after its own, found by trying.
    let mut found = None;
    'search: for first in 0..=0xffu8 {
        for second in [0x00, 0x05, 0x44, 0x84, 0xc0, 0xc8] {
            let mut bytes = vec![first, second];
            bytes.extend([0x24, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x01, 0x02]);
            let read = Cell::new(0);
            let Ok(decoded) = unshared(|| {
                decode_instruction_no_pcode(&reference, &bytes, 0x1000, None, Some(&read))
            }) else {
                continue;
            };
            let witness = binding_address_use::capture(|| {
                unshared(|| decode(&reference, &bytes, 0x1000, None))
            })
            .1;
            if read.get() > decoded.length && !witness.pc_value_read {
                found = Some((bytes, decoded.length, read.get()));
                break 'search;
            }
        }
    }
    let (bytes, length, read) =
        found.expect("some x86 instruction's bind reads past its own bytes");
    for address in [0x1000, 0x2000, 0x3000] {
        decode(&compiled, &bytes, address, None);
    }
    let bindings = of(&compiled).unwrap();
    assert_eq!(bindings.kept_count(), 1, "kept for {:02x?}", &bytes[..read]);
    let handed_out = bindings.shared_count();
    assert!(handed_out >= 4);

    // Cut at the instruction's end, the window no longer holds what the bind
    // read, so the kept binding is not this window's.
    let cut = &bytes[..length];
    assert_eq!(
        decode(&compiled, cut, 0x4000, None),
        unshared(|| decode(&reference, cut, 0x4000, None))
    );
    assert_eq!(bindings.shared_count(), handed_out);

    // Another byte where the bind read past the instruction is another key.
    let mut other = bytes.clone();
    other[read - 1] ^= 0xff;
    assert_eq!(
        decode(&compiled, &other, 0x5000, None),
        unshared(|| decode(&reference, &other, 0x5000, None))
    );
    assert_eq!(bindings.shared_count(), handed_out);

    // And any window that starts with the bytes it read is handed it.
    let mut longer = bytes[..read].to_vec();
    longer.extend([0xaa, 0xbb]);
    assert_eq!(
        decode(&compiled, &longer, 0x6000, None),
        unshared(|| decode(&reference, &longer, 0x6000, None))
    );
    assert_eq!(bindings.shared_count(), handed_out + 2);
}

#[test]
fn a_frontend_keeps_no_more_than_its_payload_limit() {
    const LIMIT: usize = 64 * 1024;
    let compiled = frontend();
    let reference = frontend();
    let bindings = compiled
        .root_bindings
        .get_or_attach(|| RootBindings::with_payload_limit(LIMIT))
        .unwrap();
    // 600 encodings of `mov eax, imm32`, each bound three times.
    for round in 0..3 {
        for value in 0..600u32 {
            let mut bytes = vec![0xb8];
            bytes.extend(value.to_le_bytes());
            let with = decode(&compiled, &bytes, 0x1000, None);
            if round == 2 && value % 50 == 0 {
                assert_eq!(with, unshared(|| decode(&reference, &bytes, 0x1000, None)));
            }
        }
    }
    let kept = bindings.kept_count();
    let payload = bindings.payload.load(Ordering::Relaxed);
    assert!(payload <= LIMIT, "kept {payload} bytes of payload");
    assert!(
        (8..600).contains(&kept),
        "the limit must be reached, and only after something was kept: kept {kept}"
    );
    assert!(
        payload + LIMIT / 8 > LIMIT,
        "keeping stops at the limit, not before it: kept {payload} of {LIMIT} bytes"
    );
}

#[test]
fn threads_that_decode_together_keep_each_binding_once() {
    let compiled = frontend();
    let (bytes, starts) = stream(0xc0ffee, 500);
    std::thread::scope(|scope| {
        for thread in 0..4u64 {
            let (compiled, bytes, starts) = (&compiled, &bytes, &starts);
            scope.spawn(move || {
                let reference = frontend();
                for index in 0..starts.len() {
                    let window = &bytes[starts[index]..];
                    let address = 0x10_0000 * (thread + 1) + starts[index] as u64;
                    assert_eq!(
                        decode(compiled, window, address, None),
                        unshared(|| decode(&reference, window, address, None)),
                        "thread {thread}, instruction {index}"
                    );
                }
            });
        }
    });
    let bindings = of(&compiled).unwrap();
    let mut keys: Vec<_> = bindings
        .kept
        .iter()
        .filter_map(|slot| slot.get())
        .map(|kept| {
            (
                kept.context_register,
                kept.context_known_mask,
                kept.bytes.clone(),
            )
        })
        .collect();
    let kept = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), kept, "a key sits in one slot");
    assert!(
        kept >= 80 && bindings.shared_count() >= 2000,
        "kept {kept}, handed out {}",
        bindings.shared_count()
    );
    // Prefix-free: no kept key starts with another kept key of its context.
    for (register, known, key) in &keys {
        assert!(
            !keys.iter().any(|(other_register, other_known, other)| {
                (other_register, other_known) == (register, known)
                    && other.len() < key.len()
                    && key.starts_with(other)
            }),
            "kept key {key:02x?} starts with another kept key"
        );
    }
}

#[test]
fn two_bindings_are_the_same_only_if_every_part_is() {
    let compiled = frontend();
    let bind = |bytes: &[u8], address: u64| {
        let ctx = {
            let mut ctx = CompiledInstructionContext::parse(bytes, address).unwrap();
            ctx.context_register = compiled.default_context;
            ctx.context_known_mask = compiled.default_context_known_mask;
            ctx
        };
        bind_unshared(&compiled, &ctx, address).unwrap()
    };
    let one = bind(&[0x48, 0x89, 0xc8], 0x1000);
    assert!(same_binding(&one, &bind(&[0x48, 0x89, 0xc8], 0x9000)));
    // Another register in a nested operand, another immediate, another
    // instruction, and the same relative jump at another address.
    assert!(!same_binding(&one, &bind(&[0x48, 0x89, 0xc9], 0x1000)));
    assert!(!same_binding(
        &bind(&[0xb8, 1, 0, 0, 0], 0x1000),
        &bind(&[0xb8, 2, 0, 0, 0], 0x1000)
    ));
    assert!(!same_binding(&one, &bind(&[0x90], 0x1000)));
    assert!(!same_binding(
        &bind(&[0xeb, 0x10], 0x1000),
        &bind(&[0xeb, 0x10], 0x2000)
    ));
    let mut longer = one.clone();
    longer.length += 1;
    assert!(!same_binding(&one, &longer));
}

/// What a witness around the root bind of `window` at `address` records, and
/// whether that bind was handed a kept binding.
fn witnessed_root_bind(
    compiled: &CompiledFrontend,
    window: &[u8],
    address: u64,
) -> (bool, (bool, u64)) {
    let mut ctx = CompiledInstructionContext::parse(window, address).unwrap();
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    let handed_out = || of(compiled).unwrap().shared_count();
    let before = handed_out();
    let (bound, witness) =
        binding_address_use::capture(|| bind_root(compiled, &ctx, window, address).map(|_| ()));
    bound.unwrap();
    (
        handed_out() > before,
        (witness.pc_value_read, witness.max_checked_offset),
    )
}

#[test]
fn a_witness_around_a_decode_sees_the_offsets_a_kept_bindings_bind_checked() {
    let shared = frontend();
    let reference = frontend();
    let (bytes, starts) = stream(0x0ff5e7, 300);
    let (mut handed_out, mut checked) = (0usize, 0usize);
    // Three passes: a key is bound, bound again and kept, then handed out.
    for pass in 0..3u64 {
        for &start in &starts {
            let window = &bytes[start..];
            let address = 0x40_1000 + 0x10_0000 * pass + start as u64;
            let (kept, with) = witnessed_root_bind(&shared, window, address);
            let (_, without) = unshared(|| witnessed_root_bind(&reference, window, address));
            assert_eq!(
                with, without,
                "the witness around the bind at 0x{address:x} (handed a kept binding: {kept})"
            );
            if kept {
                handed_out += 1;
                checked += usize::from(without.1 > 0);
            }
        }
    }
    assert!(
        handed_out >= 400 && checked >= 200,
        "the comparison must cover kept bindings whose bind checked an offset: \
         handed out {handed_out}, with a checked offset {checked}"
    );
}

#[test]
fn what_runs_unobserved_is_no_part_of_the_capture_around_it() {
    let ((), witness) = binding_address_use::capture(|| {
        binding_address_use::checked_offset(3);
        binding_address_use::unobserved(|| {
            binding_address_use::checked_offset(9);
            binding_address_use::read_pc();
            // A capture inside is its own.
            let ((), inner) = binding_address_use::capture(binding_address_use::read_pc);
            assert!(inner.pc_value_read);
        });
        binding_address_use::checked_offset(5);
    });
    assert_eq!(
        (witness.pc_value_read, witness.max_checked_offset),
        (false, 5)
    );
}

#[test]
fn a_binding_too_large_to_keep_has_no_retained_payload() {
    let compiled = frontend();
    let base = super::super::decode_instruction_raw_state(&compiled, &[0x57], 0x1000).unwrap();
    assert!(retained_payload(&base).is_some());

    let mut huge = base.clone();
    huge.construct_nodes.reserve(ENTRY_LIMIT);
    assert!(retained_payload(&huge).is_none());

    let mut huge = base.clone();
    let handle = huge.handles.first_mut().unwrap();
    handle.debug_value = Some(BoundOperand::NamedVarnode {
        name: "x".repeat(ENTRY_LIMIT + 1).into(),
        display_index: None,
        size: 0,
    });
    assert!(retained_payload(&huge).is_none());

    // A space name is the frontend's own, shared by every handle in that
    // space, so however long it is, a kept binding does not own it.
    let mut shared = base;
    let handle = shared.handles.first_mut().unwrap();
    handle.fixed.space.as_mut().unwrap().name = "x".repeat(ENTRY_LIMIT + 1).into();
    assert!(retained_payload(&shared).is_some());
}

#[test]
fn a_witness_merges_discarded_nested_paths_and_unwinds() {
    let (_, witness) = binding_address_use::capture(|| {
        binding_address_use::checked_offset(7);
        let _ = binding_address_use::capture(|| {
            binding_address_use::read_pc();
            binding_address_use::checked_offset(19);
            Err::<(), _>("discarded")
        });
        let _ = std::panic::catch_unwind(|| {
            let _ = binding_address_use::capture(|| {
                binding_address_use::checked_offset(23);
                panic!("discarded branch")
            });
        });
        Ok::<_, ()>(())
    });
    assert!(witness.pc_value_read);
    assert_eq!(witness.max_checked_offset, 23);
    let (_, empty) = binding_address_use::capture(|| ());
    assert!(!empty.pc_value_read);
    assert_eq!(empty.max_checked_offset, 0);
}
