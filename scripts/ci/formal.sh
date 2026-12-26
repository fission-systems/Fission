#!/usr/bin/env bash
# Orchestrate the existing formal commands on a disposable Linux runner.
set -euo pipefail
: "${SHA:?expected candidate SHA}" "${SUITE:?expected verification suite}"
[[ "$SHA" == "$(git rev-parse HEAD)" ]] || { echo "Wrong candidate" >&2; exit 1; }
out=target/formal-ci
mkdir -p "$out"
summary=${GITHUB_STEP_SUMMARY:-$out/summary.md}

measure() {
    local name=$1 start=$SECONDS status=0
    shift
    "$@" || status=$?
    printf '%s\t%s\t%s\n' "$name" "$status" "$((SECONDS - start))" >> "$out/timing.tsv"
    printf -- '- %s exited %s after %ss\n' "$name" "$status" "$((SECONDS - start))" >> "$summary"
    return "$status"
}

# Keep the two long measurements independent of each other and of negative controls.
if [[ ${1:-} == kernels ]]; then
    unset FISSION_FORMAL_LIMIT FISSION_FORMAL_ONLY
    ulimit -c 0
    status=0
    tests=(cargo test --locked -p fission-dir --lib)
    corpus=optimizer_rewrites_through_the_checker
    replay=replay_costs_on_the_optimizer_corpus
    measure controls "${tests[@]}" formal:: -- --include-ignored --skip "$corpus" --skip "$replay" \
        --nocapture --test-threads=1 2>&1 | tee "$out/controls.log" || status=1
    measure corpus "${tests[@]}" "formal::tests::$corpus" -- --ignored --exact \
        --nocapture --test-threads=1 2>&1 | tee "$out/corpus.log" || status=1
    measure replay "${tests[@]}" "formal::replay::tests::$replay" -- --ignored --exact \
        --nocapture --test-threads=1 2>&1 | tee "$out/replay.log" || status=1
    python3 scripts/ci/formal_evidence.py "$out" >> "$summary" || status=1
    exit "$status"
fi

case "$SUITE" in
    candidate|nightly|release) ;;
    *) echo "Unknown suite" >&2; exit 2 ;;
esac
check_base() {
    local recovery="$out/base-revalidation" code=0
    (cd "$base_dir" && python3 formal/registry/check.py --json) > "$out/base.json" || code=$?
    if [[ "$code" == 0 ]]; then
        return 0
    fi
    [[ "$code" == 1 ]] || return 1
    mkdir "$recovery" || return 1
    mv "$out/base.json" "$recovery/stale.json" || return 1
    echo "Base audit failed. Checking the reviewed Cargo.toml recovery pin for $base." >> "$summary"
    measure base-revalidation python3 scripts/ci/formal_base.py "$base_dir" "$recovery" "$base" || return 1
    cp "$recovery/report.json" "$out/base.json" || return 1
    echo "Compared against a fresh strict base replay and conformance run." >> "$summary"
}

formal=(cargo xtask formal)
measure interface cargo test --locked -p xtask formal_interface_contract
measure audit "${formal[@]}" audit --json > "$out/audit.json"
compare=()
replay=()
missing_base=0
if [[ "$SUITE" == candidate ]]; then
    # A failed diff selects all IDs inside xtask. Never use a failed base as evidence.
    measure check "${formal[@]}" check --base "${BASE:?expected base}" \
        --output "$out/scalar" --json > "$out/check.json"
    base_dir=$(mktemp -d "${RUNNER_TEMP:?}/formal-base.XXXXXXXX")
    if base=$(git rev-parse --verify --end-of-options "$BASE^{commit}") &&
        git worktree add --quiet --detach "$base_dir" "$base" &&
        check_base; then
        compare=(--base-report "$out/base.json")
    else
        missing_base=1
        echo "Base proof report unavailable. Full conformance required." >> "$summary"
        if [[ ! -d "$out/scalar" ]]; then
            measure fallback "${formal[@]}" conformance --output "$out/scalar" --json > "$out/fallback.json"
        fi
    fi
else
    replay=(--replay)
    measure scalar "${formal[@]}" conformance --output "$out/scalar" --json > "$out/check.json"
fi
measure prove "${formal[@]}" prove ${replay[@]+"${replay[@]}"} --json > "$out/prove.json"
# The suites that compare the emulator: P-code programs and time travel.
emulator() {
    "${formal[@]}" conformance --output "$out/$1" --suite "$1" --timeout 1200 --json "${@:2}"
}
unless=()
if [[ "$SUITE" == candidate ]]; then
    # Unrelated changes skip the emulator build. An unavailable diff never does.
    unless=(--base "$BASE")
fi
for suite in pcode replay; do
    measure "$suite" emulator "$suite" ${unless[@]+"${unless[@]}"} > "$out/$suite.json"
    jq -r --arg suite "$suite" '"\($suite) conformance \(.status): \(.reason)"' "$out/$suite.json" |
        tee -a "$summary"
done
evidence=()
if [[ -d "$out/scalar" ]]; then
    evidence=(--evidence "$out/scalar")
fi
measure report "${formal[@]}" report ${evidence[@]+"${evidence[@]}"} ${compare[@]+"${compare[@]}"} --json > "$out/report.json"
jq -e --arg sha "$SHA" '.source_revision == $sha and .status == "passed" and
    .profile == "strict" and .metrics.stale_proofs == 0' "$out/report.json"
jq '.metrics' "$out/report.json" >> "$summary"
if [[ "$SUITE" == release ]]; then
    # Fresh source, Lake outputs, Rust target and scalar bundle. Keep identical relative paths.
    repeat=$(mktemp -d "${RUNNER_TEMP:?}/formal-repeat.XXXXXXXX")
    git worktree add --quiet --detach "$repeat" "$SHA"
    (
        cd "$repeat"
        unset CARGO_TARGET_DIR
        "${formal[@]}" conformance --output "$out/scalar" --json > /dev/null
        emulator pcode > /dev/null
        emulator replay > /dev/null
        "${formal[@]}" report --evidence "$out/scalar" --json
    ) > "$out/repeat.json"
    cmp "$out/report.json" "$out/repeat.json"
    for suite in scalar pcode replay; do
        cmp "$out/$suite/results.jsonl" "$repeat/$out/$suite/results.jsonl"
    done
fi
[[ "$missing_base" == 0 ]]
