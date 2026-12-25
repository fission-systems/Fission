# fission-midend-structuring

The structuring owner (ADR 0012): turns a function's control-flow graph and
its PreHIR blocks into structured statements (`if`, loops, `switch`, and a
`goto` where no structure expresses the flow). It holds the CFG analysis,
the structuring strategies, the free-function lowering of each construct,
and the `StructuringHost` trait they run against.

NIR owns the structuring choice and must stay semantically identical to the
source; a `goto` is not a failure (ADR 0015, ADR 0021). A change here is
judged by `fission_cli verify`, not by goto count.

## What it owns

- **`host`**: `StructuringHost`, the trait every free function takes
  (`&mut impl StructuringHost`). The production host is `PreviewBuilder` in
  `fission-pcode` (`src/midend/structuring/host_impl.rs`); part of the
  guarded-tail, linear, switch and loop lowering bound to it still lives
  there.
- **`cfg_analysis`**: pure CFG facts: `DomTree`, `PostDomTree`,
  `DominanceFrontier`, `SccAnalysis`, edge classes, follow blocks, and the
  `CfgFactCache` that holds them.
- **Strategies**:
  - `collapse_graph`, `collapse_shapes`, `collapse_structure`,
    `collapse_loop`: a CFG that shrinks as regions are folded, region
    discovery over it, Ghidra-aligned `CollapseStructure` (reference:
    `blockaction.cc`) and its goto-edge virtualization;
  - `collapse_driver`: the match-fold driver;
  - `reaching_conditions`, `reaching_driver`, `reaching_emit`: DREAM
    structuring from the condition under which each node executes (on by
    default; `FISSION_DREAM=0` opts out);
  - `sailr_driver`: SAILR structuring, Phoenix schemas with compiler-aware
    concessions (opt-in, `FISSION_SAILR=1`);
  - `sese_discovery`, `sese_driver`: SESE region discovery and the
    multiblock driver;
  - `fcs`: Frontier-Constrained Structuring, an experiment (opt-in,
    `FISSION_FCS=1`): a planner writes a certificate, `emit` turns it into
    statements, and an independent checker compares both with the graph. The
    one-pass `planner` takes any graph with one entry, loops included; the
    `host` adapter gives it loop-free functions of any size. The exhaustive
    `chart` is called by tests and benches only.
- **Lowering** of each construct as free functions: `conditionals`
  (`if`, short-circuit), `loops` (`while`, `for`, `do-while`, infinite
  loops), `switch` (including compare-chain parsing), `guarded_tail`,
  `linear_body` and `linear_recovery`; `regions` (region kinds and the
  proofs a region carries); `irreducible` (node splitting for irreducible
  SCCs, Ramalingam 1996).
- **Guard meaning**: `boolean` decides what a guard means rather than what
  it looks like; `bdd` holds reduced ordered BDDs for guards and reaching
  conditions.
- **Admission and cleanup**: `admission` (the structuring gate and budget
  decision), `cleanup` (label cleanup and `finalize_structured_body`),
  `orphan_repair` (orphan-goto repair, Ghidra's `ruleBlockGoto` analog).
- **Comparison**: `structuring_quality` compares two structurings of one
  function; `candidate_frontier` keeps bounded Pareto frontiers over
  candidates (research prototype).

Among workspace crates it depends on `fission-core`,
`fission-midend-core` and `fission-midend-prehir` only; there is no edge to
`fission-pcode`. It must not call HIR presentation
(`scripts/check/owner_boundaries.sh`), and `scripts/check/pass_gate_patterns.sh`
rejects function-name and address branches here.

## Who uses it

`fission-pcode` (the `PreviewBuilder` host and the structuring pass) and
`fission-decompiler` (re-exported as `midend_structuring`).

## Testing

```bash
cargo nextest run -p fission-midend-structuring
cargo bench --profile quick-release -p fission-midend-structuring
```

Most tests sit beside the code in `src/` (they reach private helpers),
among them the SAILR differential checks in
`src/sailr_driver_differential_tests.rs`, which run the input CFG and the
structured body through two small interpreters and compare return value,
final memory and call order. `tests/integration/` is one test binary
(`main.rs`) with a module per concern:

- `collapse_graph_property`: a seeded property campaign for `CollapseGraph`
  contraction against an independent quotient-graph model, with a shrinker,
  replayed minimized cases, and faulty test-local implementations the
  harness must catch (`FISSION_PROP_SEED`, `FISSION_PROP_CASES` override
  the seed and case count);
- `fcs`, `fcs_dispatch`, `fcs_host`, `fcs_large`, `fcs_loops`: the FCS chart,
  exhaustive Oracle and checker, `switch`es, the host adapter, graphs of any
  size, and loops; `fcs_run` is their shared interpreter;
- `fcs_planner`: the one-pass FCS planner: shapes, random graphs with and
  without cycles, its `goto` count against the exhaustive search on every
  loop-free graph of up to five blocks, on random ones, and on
  `fixtures/fcs_real_graphs.txt`, and against PR #2842's on the cyclic graphs
  of `fixtures/fcs_loop_graphs.txt`;
- `virtual_goto_soundness`: regression tests for virtualized `Cond` and
  `Fallthrough` edges across `collapse_driver` and `reaching_driver`, on a
  mock host.

`fixtures/fcs_real_graphs.txt` holds 473 distinct loop-free graphs of at most
seven blocks from real functions, one per line, terminators only: `S1,2,3` is a
`switch`, `C1,2` a test (true target first), `B2` a branch, `R` a `return`.

`fixtures/fcs_loop_graphs.txt` holds cyclic graphs, 1,347 random ones
(`# random`) and 336 distinct ones of 2 to 16 blocks from real functions
(`# real`). Each line is the number of `goto`s that the structuring of PR #2842
wrote for a graph, then its terminators as above. In each part the planner may
write at most 5% more `goto`s in total.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-midend-structuring`, `cargo check`; `scripts/check/owner_boundaries.sh`, `scripts/check/pass_gate_patterns.sh` |
| L1 | unit and differential tests in `src/`; `tests/integration/` (property, regression); `fission-pcode`'s structuring tests |
| L2 | `benches/` (dominance, post-dominance, SCC, follow blocks, boolean and BDD queries, FCS planning on synthetic graphs and formulas; counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target (input is the builder's CFG, not untrusted bytes) |
| L4 | `fission_cli verify` (the verify gate) and FreshBench through `fission_cli decomp` |
