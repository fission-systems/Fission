#!/usr/bin/env bash
# Optional-feature suites, exactly as .github/workflows/reusable-run-tests.yml
# runs them when the feature owner is affected (sentry: when its inputs
# change). Also called by `cargo xtask preflight`.
#
#   feature_suite.sh interactive_runtime|script_emulator|emulator_jit|emulator_softfloat|cli_alt|sentry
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
  emulator_jit)
    # The full-system emulator with its opt-in JIT: only these tests differ
    # with the feature.
    run cargo nextest run --locked --no-tests=fail -p fission-emulator --features jit -E 'test(/^(jit_differential|system|system_x86|system_devices)::/)'
    ;;
  emulator_softfloat)
    run cargo check -p fission-emulator --features softfloat --all-targets --locked
    ;;
  cli_alt)
    run cargo check -p fission-cli --no-default-features --locked
    run cargo check -p fission-cli --no-default-features --features allocator-jemallocator --locked
    ;;
  sentry)
    # Opt-in Sentry reporting: the scrub/no-leak tests exist only with the feature.
    run cargo nextest run --locked --no-tests=fail -p fission-cli --features sentry --lib -E 'test(/^telemetry::/)'
    ;;
  *)
    echo "usage: $0 {interactive_runtime|script_emulator|emulator_jit|emulator_softfloat|cli_alt|sentry}" >&2
    exit 2
    ;;
esac
