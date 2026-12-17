# fission-knowledge

Fission-side consumer boundary for the Fission Knowledge Base (FKB) Rust
resolver crate (`fission-kb` from `fission-systems/fission-data`).

Loads a verified FPK2 generation from `FISSION_FKB_GENERATION` (or an explicit
path), identifies function candidates from raw function bytes/fingerprints, and
resolves analysis-usable TypeDB layouts and prototypes while enforcing
`TrustDecision::is_analysis_usable()`.
