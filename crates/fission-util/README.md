# fission-util

Small in-house building blocks that replace external crates. It is a leaf
crate: no workspace dependencies, and outside the standard library only the
OS bindings (`libc` on Unix, `windows-sys` on Windows).
[`docs/DEPENDENCY_REDUCTION.md`](../../docs/DEPENDENCY_REDUCTION.md) records
what each module replaces and why.

## What it owns

| Module | Replaces | Entry points |
|---|---|---|
| `sha256` | `sha2` | `sha256(data)`, streaming `Sha256` (FIPS 180-4) |
| `blake3` | `blake3` | `hash(input)`, streaming `Hasher` (unkeyed mode, 32-byte output, portable scalar code) |
| `lru` | `lru` | `LruCache` with O(1) `get` / `put` |
| `dirs` | `dirs` | `home_dir`, `cache_dir`, `config_dir`, `data_dir` (XDG on Unix, `~/Library` on macOS, known folders on Windows) |
| `tempdir` | `tempfile` | `tempdir()`, `tempdir_in()`, a `TempDir` removed on drop, `private_temp_dir(name)`, `sweep_stale` |
| `hex` | (none) | `to_hex(bytes)` (lowercase) |
| `process_tree` | (none) | `ProcessTree::spawn`, `kill` (the child and everything it started) |
| `job` | (none, Windows only) | `Job::contain(&Child)`, `Job::terminate()` (kill-on-close Job Object for process trees) |

## Who uses it

Most of the workspace: `fission-core`, `fission-loader`, `fission-sleigh`,
`fission-decompiler`, `fission-cli`, `fission-static`, `fission-dir`,
`fission-project`, `fission-evidence`, `fission-signatures`, and others
(hashing, caches, platform directories, test temp directories).

## Testing

```bash
cargo nextest run -p fission-util
```

Each module has unit tests beside it (the BLAKE3 test vectors across block,
chunk and tree boundaries, LRU eviction order, directory resolution rules).
`tests/golden.rs` pins known answers frozen from independent
implementations: the SHA-256 digests come from Python's `hashlib`, and the
platform directories follow the rules for the host. When the crate was
introduced it first ran differential tests against the crates it replaced
(`sha2`, `dirs`, `lru`) on Linux and macOS CI before those dev-dependencies
were dropped.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-util`, `cargo check`; `dirs` has per-OS code, so a change there needs a build on each OS it touches |
| L1 | unit tests in each module; `tests/golden.rs` known answers |
| L2 | none yet (the hashes are on the resource-loading path) |
| L3 | `dirs` calls OS APIs through `libc` and `windows-sys` in `unsafe` blocks; no Miri or fuzz target yet |
| L4 | every crate that hashes, caches or resolves directories through it |
