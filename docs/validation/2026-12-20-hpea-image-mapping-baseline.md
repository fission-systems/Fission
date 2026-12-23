# HPEA-00: image mapping and loader baseline protocol

Status: measurement harness, not measured results. Base source inspected at
`ee967d1173280be9238480a55d6bb73966c37ccb`. No throughput or RSS
improvement is claimed.

## Current implementation

Linux ELF (including PT_LOAD and section fallback), Windows PE sections and
Linux dynamic-library mappings call `MachineState::load_image_range`. It
zeros the requested span sparsely using `zero_range` and copies only the file
prefix. The PE header path also copies file bytes directly. Full zero-tail
pages need not exist in the address-space map. Existing persistent maps and
COW concrete pages share snapshots, but the file prefix is copied into owned
guest pages.

The generic `map_binary_to_state` path instead allocates a zeroed buffer of
the section's virtual size, copies the file bytes into it and writes the full
buffer to RAM. This is a separate optimization target from binary-backed
pages; do not regress the sparse semantics of the other loaders.

## Reproduction

Run the existing dependency-free benchmark targets with the same toolchain,
profile, host, thread policy and workload on the baseline harness commit and
candidate (owner-managed on the shared machine):

```sh
cargo bench --profile quick-release -p fission-loader --bench throughput
cargo bench --profile quick-release -p fission-emulator --bench throughput
```

For the trace owned/view comparison, use the corresponding benchmark cases
in HPEA-01 (PR #2704), once qualified. These are complementary to the
loader/guest mapping baseline, not a substitute for it.

The cases are:

- Loader: owned and borrowed reads of 8, 32, 256 and 2048 bytes; scalar u64
  reads. Same address and input buffer in each pair.
- Emulator: common image range and generic mapping, with file/virtual lengths
  4 KiB/4 KiB, 64 KiB/64 KiB, 64 KiB/1 MiB and 1 MiB/1 MiB.
- Empty machine creation/drop as a fixed-cost control. Setup of the binary
  fixture is outside the measured closures. Both mapping cases include
  fresh machine construction/drop; the generic mapper additionally installs
  permissions, stack and brk mappings, so compare each path to itself across
  revisions, not just the two paths to each other.
- Read back and compare the file prefix and zero tail outside timing; report
  logical RAM page entries (not physical memory use) independently.

Record revision, host, toolchain, profile, input sizes, repetitions,
mean/p50/p95, allocs/op, allocated bytes/op, deallocs/op and page entries.
The counting allocator tracks cumulative allocation requests including
reallocations, not peak RSS, live bytes or exact memcpy traffic. Report those
separately if a supported profiler measures them. Repeat on an idle host;
retain raw outputs and report run-to-run spread.

## HPEA-02 qualification

1. First eliminate the generic mapper's section-sized temporary and preserve
   zero-tail, address validation, overlapping section behavior and protection
   semantics. Reject or handle truncated input explicitly; never panic or
   silently change a mapping.
2. Investigate immutable binary-backed pages using checked ranges of the
   loader-owned stable buffer, not externally mutable mmap. Only fully
   covered pages are eligible initially; materialize partial or overlapping
   pages as needed. Keep the sparse absent-page zero representation.
3. Audit every concrete read/write, shadow promotion, equality, tracing,
   snapshot encode/decode, restore, and page invalidation consumer. Copy on
   first mutation, preserve old bytes/shadow and snapshot isolation. Do not
   serialize host pointers or require the external executable to restore an
   otherwise self-contained snapshot. Preserve page protection, relocation,
   SMC cache invalidation, guest address limits and deterministic replay.
4. Add independent byte-level reference tests for aligned and unaligned
   mappings, partial/truncated ranges, zero tails, overlapping ranges,
   writes/relocations, symbolic shadow, snapshot roundtrip and executable
   page mutation. Run the existing emulator regression and semantic verify
   gates as applicable. Report any untested architecture or feature.

Only proceed from an actual baseline; the harness itself is not evidence of
a speedup. Do not add a second interpreter, dependencies or unsafe code to
the emulator for this work.
