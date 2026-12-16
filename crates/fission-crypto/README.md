# fission-crypto

Known cryptographic constants and a scanner that finds them in bytes. Most
ciphers and hashes cannot be written without their constants (an S-box, a
round-constant table, an initial state, a CRC table), so finding those bytes in
an image names the algorithm, and the function that reads them is the one to
look at first.

The crate is a leaf: it knows nothing about binary formats. It turns each
constant into the bytes it has in memory and searches a byte window for them;
the caller supplies the window and maps an offset back to an address.

## What it owns

- The constant tables: AES (S-boxes, T-tables), SHA-1, SHA-256, MD5,
  CRC-32, CRC-32C, ChaCha / Salsa20, TEA, MT19937 and the Base64 alphabet.
  Large tables are computed from their definitions (field arithmetic,
  polynomials, roots of primes), not typed in, so a typo cannot hide in them.
- `patterns(big_endian)` / `all_patterns(big_endian)`: every constant as a
  `Pattern` (algorithm, constant, `Encoding`, bytes) in the target's byte
  order.
- `scan(window, patterns, limit)`: one pass over a window, returning
  `Finding`s (offset and pattern), stopping at `limit`.

A hit says the bytes occur, not that the code uses them as a cipher. An
implementation that derives its table at run time, or splits a constant across
instructions, has nothing to find.

## Who uses it

`fission-cli`'s `search --crypto` (and the MCP `search` tool's `crypto`
argument).

## Testing

```bash
cargo nextest run -p fission-crypto
```

The unit tests in `src/lib.rs` pin every computed table to the values
published in its standard (FIPS 197, FIPS 180-4, RFC 1321, the CRC
polynomials), check every shipped table against a digest, and compare the
one-pass scanner with a quadratic reference scan on overlapping windows.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-crypto`, `cargo check` |
| L1 | unit tests in `src/lib.rs` (known answers from the standards, differential scan check); `fission-cli`'s `crypto_search_cli` integration test |
| L2 | none yet |
| L3 | the scanner reads arbitrary bytes; it has no `unsafe` and no fuzz target yet |
| L4 | `search --crypto` on real binaries through the CLI |
