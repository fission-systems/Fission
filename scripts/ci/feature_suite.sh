#!/usr/bin/env bash
# Optional-feature suites, exactly as .github/workflows/reusable-run-tests.yml
# runs them when the feature owner is affected. Also called by
# `cargo xtask preflight`.
#
#   feature_suite.sh interactive_runtime|script_emulator|emulator_softfloat|plugin_interactive|cli_alt|mcp_http
set -euo pipefail

run() {
  echo "+ $*" >&2
  "$@"
}

case "${1:-}" in
  interactive_runtime)
    run cargo nextest run --locked --no-tests=fail -p fission-dynamic --features interactive_runtime
    ;;
  script_emulator)
    run cargo nextest run --locked --no-tests=fail -p fission-script --features emulator
    ;;
  emulator_softfloat)
    run cargo check -p fission-emulator --features softfloat --all-targets --locked
    ;;
  plugin_interactive)
    run cargo check -p fission-plugin --features interactive_runtime --all-targets --locked
    ;;
  cli_alt)
    run cargo check -p fission-cli --no-default-features --locked
    run cargo check -p fission-cli --no-default-features --features allocator-jemallocator --locked
    # Opt-in Sentry reporting: the scrub/no-leak tests exist only with the feature.
    run cargo nextest run --locked --no-tests=fail -p fission-cli --features sentry --lib -E 'test(/^telemetry::/)'
    ;;
  mcp_http)
    # The isolated Streamable HTTP transport (and its tests) is Linux-only.
    if [ "$(uname -s)" != Linux ]; then
      echo "mcp_http: Linux only; skipped on $(uname -s)" >&2
      exit 0
    fi
    run cargo clippy -p fission-mcp --features http --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity
    run cargo nextest run --locked --no-tests=fail -p fission-mcp --features http
    run cargo check -p fission-cli --features mcp-http --locked
    ;;
  *)
    echo "usage: $0 {interactive_runtime|script_emulator|emulator_softfloat|plugin_interactive|cli_alt|mcp_http}" >&2
    exit 2
    ;;
esac
