# CPU and memory profiling on Apple M4 Pro

The measured source is `100878b1593890e578525d372738b5e14778b50d`. The upstream main observed during this experiment was `29023a39abc0bb285255c926536ebf36bf7f4546`; this report does not characterize that entire newer tree. The host has 10 performance cores, 4 efficiency cores, 24 GiB RAM and a 20-core integrated GPU.

## Measurement contract

Build with `cargo build --profile profiling -p fission-cli --bin fission_cli`. The effective Cargo configuration is `-O3`, ThinLTO, one codegen unit, debug information and mimalloc. The profiling executable is held fixed and SHA-256 identified. Another checkout holds the candidate so compilation cannot change the control executable.

The four inputs and addresses come from cells 03, 22, 27 and 40 of `decompiler-startup-performance.json`: Linux AArch64 Snappy O0, Windows x64 Tracy O0, Windows x64 Snappy O2 and macOS arm64 Ninja O2. Each stripped-file hash matched that existing frozen population. These are 22 function requests per pass. No corpus executable is run.

`scripts/quality/hardware_profile.py` records wall time, process CPU time, maximum RSS, page faults and context switches using `wait4`. It validates successful completion, complete requested addresses, absence of function errors and exact function-record parity after removing only the seven duration fields used by the existing startup experiment. It retains stdout/stderr and rejects changed inputs or a changed CLI. `--reference` checks another executable against a validated prior run. Existing measurement directories are rejected.

The manifest is a JSON array. Each entry contains `cell`, `binary`, `stripped_sha256`, `addresses` (integer VMAs) and `addresses_file` (hex VMAs, one per line). A typical invocation is:

```sh
python3 scripts/quality/hardware_profile.py \
  --cli /path/to/fission_cli --resource-root /path/to/Fission \
  --inputs /path/to/inputs.json --output /tmp/fission-hardware-run \
  --configs auto:auto,4:4 --repeat 3
```

Each configuration sets Rayon analysis threads and requested-function rendering workers, respectively. `auto` clears the associated inherited variable. Runs use `--no-db`, `FISSION_BENCHMARK_NO_CACHE=1` and `DECBENCH_NO_CACHE=1`. OS file caches are warm and unflushed. Other desktop builds and benchmarks were active, so wall times are exploratory and unsuitable for a general speed claim. A short runner validation overlapped the second large 4/4 run; raw measurements retain that observation.

## Observed bottleneck

An 8-second `sample` recording of the large workload completed successfully. The six resulting function records matched the ordinary run exactly. Prominent non-idle self-samples were `CompiledParserWalker::walk`, `walk_decision_tree`, `decode_operand`, `CompiledParserWalker::new`, `memmove`, `memcmp`, `mi_free` and `mi_malloc_aligned`. Waiting threads are also present, so totals across all stacks must not be presented as percentages of active CPU time. This sample covers part of preparation rather than every phase of the full run.

A CPU Counters control probe produced a valid trace with the M4's delivery, discarded, processing and useful-instruction ratios. The actual Fission recording failed with xctrace exit 139 during termination and left incomplete data. No L3/L4 hit ratio, last-level miss rate or memory-stall percentage is claimed. The successful control probe is not evidence about Fission. Raw process sampling is not a substitute for those counters.

## Tuning and GPU scope

The 24-run worker comparison returned all 132 requested function records with unchanged non-time content. Four workers reduced CPU time on the large workload but did not consistently reduce wall time or peak RSS. The results therefore do not establish a universal worker-count default.

The observed work is constructor traversal, dependent operand resolution, copying and allocation. GPU acceleration has not been benchmarked. This experiment adds no GPU backend. A GPU experiment would need an identified batch kernel and end-to-end accounting for command encoding, synchronization and output parity before a benefit could be asserted. Apple documents these costs in [Analyzing your Metal workload](https://developer.apple.com/documentation/Xcode/Analyzing-your-Metal-workload).

## Reproduction artifacts

Local raw artifacts are under `benchmark/artifacts/performance/2026-11-22-hardware/`: `source.json`, `inputs.json`, `measure.py`, `compare.py`, per-run measurements and stdout/stderr, the failed counter trace, and the successful `sample.txt`. They include immutable executable and input hashes. The tracked compact JSON accompanies this report. The four runner tests check timing normalization and leading logs, incomplete functions, changed code, cross-binary references and preservation of existing results.
