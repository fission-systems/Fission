# fission-provider

The host side of the Fission extension protocol
([RFC 0001](https://github.com/fission-systems/fission-plugin-api/blob/main/docs/rfcs/0001-general-extension-protocol.md)).

A provider is another process that serves part of Fission over the protocol.
This crate reads its manifest, starts it, negotiates, holds it to caps and
deadlines, and records where its answers came from. `fission_cli debug
--provider` is its first user ([ADR 0041](../../docs/adr/0041-native-debugger-provider.md)).

## What it enforces

- A provider starts only when a caller names it.
- Unknown manifest keys are refused, and a pinned `sha256` must match.
- The environment is cleared except for the manifest's `env` names,
  `PROVIDER_CACHE` and `PROVIDER_SCRATCH`.
- Frame, total-output and notification caps, and a deadline on every request.

## What it does not do

It is not a sandbox. No launcher is delegated to yet, so network, filesystem
and child processes are reported as `unconfined`.

## Verification

```sh
cargo test -p fission-provider
```
