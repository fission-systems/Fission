# fission-knowledge

Fission-side consumer boundary for the Fission Knowledge Base (FKB) Rust
resolver crate (`fission-kb` from `fission-systems/fission-data`).

Loads the knowledge base that `FISSION_FKB_GENERATION` names (or an explicit
path), identifies function candidates from raw function bytes/fingerprints
(including relocation-normalized matching for linked bytes), and resolves
analysis-usable TypeDB layouts, prototypes, and struct/union aggregates while
enforcing `TrustDecision::is_analysis_usable()`.

`FISSION_FKB_GENERATION` is one of these; both give the same answers:

- **An FPK3 image**, one file that is read on demand. Set
  `FISSION_FKB_IMAGE_ROOT` to the root digest it must have (64 lowercase hex
  digits); another image is refused. Without a root the whole image is validated
  when it is opened. That proves that it is well formed, not where it came from,
  so naming the file is what makes it trusted.
- **A generation directory** with `generation.json`, which is loaded and verified
  as a whole.

A knowledge base that does not open is reported once as a warning, and the run
continues without it.

Target contexts fail closed. These programs receive FKB knowledge:

- **Linux x86-64 and AArch64 ELF64 programs** in C, C++, Rust, or Go, with
  explicit OS/ABI evidence: the ELF Linux OSABI, a GNU Linux ABI-tag note, a
  glibc symbol version, or a musl program interpreter (`PT_INTERP` naming
  `/lib/ld-musl-<arch>.so.1`); and a known compiler-spec ABI. AArch64 Linux
  uses the `abi:aapcs64` target that `fission-data` names images use. A static
  musl image has no interpreter, ABI note or glibc versions; it is recognized
  only when the loader finds a positive musl-only marker: a musl start symbol
  such as `libc_start_main_stage2` or `__libc_start_init`, or an allocated-data
  string such as `/lib/ld-musl-<arch>.so.1` or `MUSL_LOCPATH`. A stripped static
  musl image without any such marker defers application; ELFOSABI SYSV and a
  static link alone are not Linux evidence.
- **Windows PE32+ programs** in C, C++, Rust, or Go. `fission-data` publishes
  no knowledge for this target. Build a names-only image from your own
  libraries, such as the static MSVC runtime, and point `FISSION_FKB_GENERATION`
  at it:

  ```sh
  # In a checkout of fission-data, rust/fission-kb:
  cargo run --release --features writer --bin fpk3 -- names --output msvc.fpk3 \
    libcmt@14.44.17.14=libcmt.lib libucrt@10.0.26100=libucrt.lib
  ```

  A function is named when Fission sees it with the same extent as in the
  library. Code that is the same under several names is not named.

Detected language markers map to the canonical FKB applicability names:
`c` (also when no marker is present), `cpp` (C++ / `cpp_rtti`), `rust`
(`rust` / `rust_vtable` / Rust identity), and `go` (`go` / Go identity or
inferred Go types). Language controls applicability only: a record applies
when its applicability covers the consumer language, so a C-only image is not
served to a C++ context unless the image also advertises `cpp`. Published
Linux knowledge is C; names images built from Linux or Windows libraries offer
C, C++, and Rust, and Go markers match only records that advertise `go`.
Unsupported or ambiguous targets and unknown language markers such as Swift or
Objective-C defer application.

Resolver matches and type/layout resolutions carry `KnowledgeProvenance` with
generation identity/manifest digest, entity/record ids, original shard claim
and record digests, evidence/attestation refs, target context, and trust
decision. Decompilation JSON emits `knowledge_provenance` records with
candidate/eligible/applied/rejected/ambiguous/superseded status,
source-attributed NIR/HIR `applications` sites (parameter index, field name and
offset), and application location; set `FISSION_KNOWLEDGE_PROVENANCE=0` to disable collection/output
without changing analysis. For legacy/FKB ablations
(`docs/KB_ABLATION.md`), opt in to
legacy FunctionDB/TypeDB provenance records with
`FISSION_KNOWLEDGE_PROVENANCE_LEGACY=1` (default off preserves the legacy-only
JSON shape).

## Microbenchmarks

Run `cargo bench --profile quick-release -p fission-knowledge --bench throughput`.
Measures eligible/rejected target contexts, warm resolver queries on the synthetic
mini-generation, byte-length scaling for misses, and provenance application-site
canonicalization scaling and allocations. No installed FKB is required.
