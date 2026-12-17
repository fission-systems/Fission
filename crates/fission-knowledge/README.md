# fission-knowledge

Fission-side consumer boundary for the Fission Knowledge Base (FKB) Rust
resolver crate (`fission-kb` from `fission-systems/fission-data`).

Loads a verified FPK2 generation from `FISSION_FKB_GENERATION` (or an explicit
path), identifies function candidates from raw function bytes/fingerprints
(including relocation-normalized matching for linked bytes), and resolves
analysis-usable TypeDB layouts, prototypes, and struct/union aggregates while
enforcing `TrustDecision::is_analysis_usable()`.

Target contexts fail closed: only Linux x86-64 ELF64 C binaries with explicit
OS/ABI evidence (ELF Linux OSABI or GNU Linux ABI-tag note, and a known
compiler-spec ABI) receive FKB knowledge; unsupported or ambiguous targets and
positive non-C language markers defer application.
