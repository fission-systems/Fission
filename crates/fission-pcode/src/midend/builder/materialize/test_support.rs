use super::*;

pub(super) fn int(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

pub(super) fn varnode(offset: u64) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

pub(super) fn constant(value: i64) -> Varnode {
    Varnode::constant(value, 8)
}

pub(super) fn op(
    seq_num: u32,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address: 0x1000 + u64::from(seq_num),
        output,
        inputs,
        asm_mnemonic: None,
    }
}

pub(super) fn block(ops: Vec<PcodeOp>) -> crate::pcode::PcodeBasicBlock {
    crate::pcode::PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        successors: Vec::new(),
        ops,
    }
}

pub(super) fn block_at(
    start_address: u64,
    index: u32,
    ops: Vec<PcodeOp>,
) -> crate::pcode::PcodeBasicBlock {
    crate::pcode::PcodeBasicBlock {
        index,
        start_address,
        successors: Vec::new(),
        ops,
    }
}

pub(super) fn pcode_function(
    blocks: Vec<crate::pcode::PcodeBasicBlock>,
) -> crate::pcode::PcodeFunction {
    crate::pcode::PcodeFunction { blocks }
}

pub(super) fn test_options() -> MlilPreviewOptions {
    let mut options = MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: crate::midend::support::CallingConvention::WindowsX64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options
}

pub(super) fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// A xorshift generator for the generated functions of the tests.
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(super) fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Storage the generated functions read and write: a return register and its
/// low half, a register with two narrower views, a register wide enough to
/// lie in two index buckets with its halves, and temporaries.
pub(super) fn storage_pool() -> Vec<Varnode> {
    vec![
        reg(0x0, 8),
        reg(0x0, 4),
        reg(0x8, 8),
        reg(0x8, 4),
        reg(0x8, 1),
        reg(0x10, 8),
        reg(0x1200, 16),
        reg(0x1200, 8),
        reg(0x1208, 8),
        varnode(0x100),
        varnode(0x108),
    ]
}

/// Blocks of up to four random ops over the pool, each ended one of five ways
/// so that the successor lists branch, join, loop and stop: falling through,
/// returning, branching, branching conditionally, or branching through a
/// table of up to three targets.
pub(super) fn generated_function(rng: &mut Rng, block_count: usize) -> crate::pcode::PcodeFunction {
    let pool = storage_pool();
    let start_of = |index: usize| 0x1000 + 0x10 * index as u64;
    let mut seq = 0u32;
    let mut blocks = Vec::new();
    for index in 0..block_count {
        let mut ops = Vec::new();
        for _ in 0..rng.below(5) {
            let target = pool[rng.below(pool.len())].clone();
            let source = pool[rng.below(pool.len())].clone();
            let next = match rng.below(7) {
                0 | 1 => op(seq, PcodeOpcode::Copy, Some(target), vec![constant(1)]),
                2 => op(seq, PcodeOpcode::Copy, Some(target), vec![source]),
                3 => op(
                    seq,
                    PcodeOpcode::IntAdd,
                    Some(target.clone()),
                    vec![target, constant(1)],
                ),
                4 => op(seq, PcodeOpcode::IntZExt, Some(target), vec![source]),
                5 => op(seq, PcodeOpcode::Call, None, vec![constant(0x9000)]),
                _ => op(
                    seq,
                    PcodeOpcode::IntAdd,
                    Some(varnode(0x200)),
                    vec![source, constant(2)],
                ),
            };
            ops.push(next);
            seq += 1;
        }
        let read = pool[rng.below(pool.len())].clone();
        let elsewhere = constant(start_of(rng.below(block_count)) as i64);
        let mut table = Vec::new();
        match rng.below(8) {
            0 | 1 => {}
            2 => ops.push(op(seq, PcodeOpcode::Return, None, vec![read])),
            3 | 4 => ops.push(op(seq, PcodeOpcode::Branch, None, vec![elsewhere])),
            5 | 6 => ops.push(op(seq, PcodeOpcode::CBranch, None, vec![elsewhere, read])),
            _ => {
                ops.push(op(seq, PcodeOpcode::BranchInd, None, vec![read]));
                table = (0..1 + rng.below(3))
                    .map(|_| rng.below(block_count) as u32)
                    .collect();
            }
        }
        seq += 1;
        let mut block = block_at(start_of(index), index as u32, ops);
        block.successors = table;
        blocks.push(block);
    }
    pcode_function(blocks)
}

/// Whether this process is a forced FCS run. A process decides once which run
/// it is, so a test that needs one runs itself again in a process of its own,
/// with the variables set, and gets `false` here. `test` is the calling test's
/// `module_path!()` and name.
pub(in crate::midend) fn in_forced_fcs_run(test: &str) -> bool {
    in_run_with(
        test,
        &[
            ("FISSION_FCS", "1"),
            ("FISSION_EXPERIMENTAL_STRUCTURING_ORACLE", "1"),
            ("FISSION_EXPERIMENTAL_STRUCTURING_FORCE", "FCS"),
        ],
    )
}

/// [`in_forced_fcs_run`] for a run in which FCS is the only structurer.
pub(super) fn in_fcs_only_run(test: &str) -> bool {
    in_run_with(test, &[("FISSION_FCS", "only")])
}

fn in_run_with(test: &str, variables: &[(&str, &str)]) -> bool {
    const AGAIN: &str = "FISSION_TEST_FCS_RUN";
    if std::env::var_os(AGAIN).is_some() {
        return true;
    }
    let (_, name) = test.split_once("::").expect("a path in this crate");
    let run = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", name, "--nocapture"])
        .env(AGAIN, "1")
        .envs(variables.iter().copied())
        .env_remove("FISSION_FCS_SEED")
        .output()
        .expect("run the test again");
    let out = String::from_utf8_lossy(&run.stdout);
    // A name that matches no test passes too, having run nothing.
    assert!(
        run.status.success() && out.contains("1 passed"),
        "{out}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    false
}
