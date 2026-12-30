# debug/1 transcripts

`session.jsonl`, `native.jsonl` and `errors.jsonl` are copies of `tests/transcripts/debug/` in
[fission-plugin-api](https://github.com/fission-systems/fission-plugin-api) at
`02e4c86785431ec6474162b7e86670b9bc69bcf2`, the commit `Cargo.toml` pins
`fission-plugin-protocol` to. Update both together.

`tests/integration/provider_transcripts.rs` replays the provider's side of them
against the adapter.
