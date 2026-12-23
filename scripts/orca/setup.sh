#!/usr/bin/env bash
# orca.yaml scripts.setup: fetch what a new workspace needs before it can build.
# It does not build: a Fission build is heavy and the dev Mac is shared.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

command -v cargo >/dev/null 2>&1 || {
  echo "setup: cargo is not on PATH; install Rust with rustup (https://rustup.rs)" >&2
  exit 1
}

# FID databases, an optional resource pinned in resources.lock, so FID tests
# run locally as in CI; a no-op when already installed.
sh scripts/install-resources.sh fid
cargo fetch --locked
