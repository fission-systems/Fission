# O0 differential triage — historical M1 sample

Status: diagnostic audit (AD-04), not a quality improvement or a correctness
verdict. This is a read-only analysis of previously produced evaluation rows;
no corpus binary was executed and no decompiler output was changed.

## Provenance

- [FreshBench run 50189072648](https://github.com/fission-systems/freshbench/actions/runs/50189072648),
  `sample-preview` artifact 17186157228.
- Downloaded ZIP SHA-256:
  `10dbdb6e326bcf4e353d5d799f6cfe4b46fc9b9c8323dc5bb5d886059d7939b6`.
- FreshBench: `70a79d8f47d973a21a9c76918ffc60edae02b909`;
  Fission: `cdd2764e4f99ec715188f23d609c14123b935066`.
- Corpus revision: `15b6f2c52c379cf9361f22edaa75886602e5e1ff`.
  Rule: `m1-sample-v1`; manifest SHA-256:
  `d64f8af35369769b0fe0b49a3b15f7165bf800c2f1997d2f1e0eca7671318318`.
- Scorer: `freshbench-2.0.0-dev+26c1ce78aa6e79f2 ged-budget=200000`.
- Comparator set for this diagnostic: angr, Ghidra, Kuna and Unlace.
  This is a selected set, not an exhaustive tool comparison.

The manifest selected 910 rows; the report contains 904 rows. The audit
filters to O0 and excludes compiler-clone rows for all tools. Each of the
five tools has the same 152 unique row keys in this slice. The binary/DIE
identity and source graph metadata agree across all five tools for every
joined key. Ghidra has one unscored row; an unscored row is not a zero-distance
result. All 152 Fission rows are scored.

## Historical observations

| Quantity | Count |
| --- | ---: |
| Fission exact zero GED | 51 / 152 |
| Fission positive GED lower bound | 101 / 152 |
| Positive distances that are exact | 47 / 101 |
| Positive-bound rows with at least one exact-zero comparator | 70 / 101 |
| Exact Fission distances among those 70 | 39 / 70 |
| Non-exact Fission distances among those 70 | 31 / 70 |

The sum of the reported Fission distances is 5,617 (mean 36.95);
the sum of the recorded lower bounds is 2,664 (mean 17.53). These are
upper/lower summaries over the historical O0 slice, not an exact mean GED
or an estimate of whole-M1 quality.

| Source CFG nodes | Rows | Fission exact zero | Differential candidates |
| --- | ---: | ---: | ---: |
| 1–2 | 16 | 14 | 1 |
| 3–5 | 32 | 17 | 13 |
| 6–20 | 48 | 17 | 27 |
| 21–50 | 32 | 3 | 19 |
| 51–100 | 15 | 0 | 7 |
| >100 | 9 | 0 | 3 |
| Total | 152 | 51 | 70 |

The 70 candidates span seven projects: i686 21, AArch64 20,
x86-64 15 and ARMv7 14. Of these, 59 have 3–50 source nodes.

| Diagnostic tag (non-exclusive) | Candidates |
| --- | ---: |
| over_noded | 60 |
| extra_return | 48 |
| lost_logical | 36 |
| extra_goto | 27 |
| extra_calls | 27 |
| under_noded | 7 |
| extra_ternary | 6 |
| missing_calls | 2 |
| lost_switch | 2 |

A tag is a symptom, not a root cause. In particular, an extra return
or goto can be a legitimate representation, and a text-level call-count
difference does not establish an omitted or duplicated machine effect.
A peer's zero GED does not establish semantic equivalence.

## Reproduce the diagnostic

Use the downloaded `sample-preview` ZIP, not the current leaderboard HTML.
This Python standard-library snippet reads the artifact without extracting it,
running a binary, or changing scores. It refuses duplicate keys, differing
populations, scorer IDs, identities or source graph metadata. The candidate
set is based on a strictly positive lower bound and exact-zero peer evidence.

```sh
python3 - /path/to/sample-preview.zip <<'PY'
import collections
import json
import sys
import zipfile

tools = ("fission", "angr", "ghidra", "kuna", "unlace")
fields = ("project", "arch", "compiler", "config", "binary", "function")
rows = {}
with zipfile.ZipFile(sys.argv[1]) as archive:
    for tool in tools:
        path = f"sample-run/rows/{tool}.jsonl"
        records = [json.loads(line) for line in archive.read(path).splitlines()]
        selected = [r for r in records if r["config"] == "O0"
                    and "compiler_clone" not in r.get("tags", [])]
        keyed = {tuple(r[f] for f in fields): r for r in selected}
        assert len(keyed) == len(selected), tool
        rows[tool] = keyed

fission = rows["fission"]
assert len({r["scorer"] for d in rows.values() for r in d.values()}) == 1
for tool in tools[1:]:
    assert rows[tool].keys() == fission.keys(), tool
    for key, row in fission.items():
        peer = rows[tool][key]
        assert peer["function_id"] == row["function_id"], (tool, key)
        assert peer["source_graph"] == row["source_graph"], (tool, key)

def exact_zero(row):
    g = row.get("ged") or {}
    return row["outcome"] == "scored" and g.get("exact") is True and g.get("value") == 0

assert all(r["outcome"] == "scored" and r.get("ged") for r in fission.values())
positive = [k for k, r in fission.items() if r["ged"]["lower_bound"] > 0]
candidates = [k for k in positive
              if any(exact_zero(rows[t][k]) for t in tools[1:])]

def band(row):
    n = row["source_graph"]["nodes"]
    return next(name for upper, name in
                [(2, "1-2"), (5, "3-5"), (20, "6-20"), (50, "21-50"),
                 (100, "51-100"), (float("inf"), ">100")] if n <= upper)

print("rows", len(fission), "zeros", sum(map(exact_zero, fission.values())))
print("positive", len(positive), "exact", sum(fission[k]["ged"]["exact"] for k in positive))
print("candidates", len(candidates), "exact", sum(fission[k]["ged"]["exact"] for k in candidates))
print("bounds sums", sum(r["ged"]["lower_bound"] for r in fission.values()),
      sum(r["ged"]["value"] for r in fission.values()))
print("bands", collections.Counter(map(band, fission.values())))
print("zero bands", collections.Counter(band(r) for r in fission.values() if exact_zero(r)))
print("candidate bands", collections.Counter(band(fission[k]) for k in candidates))
print("tags", collections.Counter(tag for k in candidates for tag in set(fission[k]["tags"])))
print("architectures", collections.Counter(k[1] for k in candidates))
print("projects", len({k[0] for k in candidates}))
PY
```

## Next investigation, not a production change

1. Establish a clean baseline with the request-address and return-type evidence
   changes integrated, and record the actual executable, corpus and scorer
   identities. The audit's historical Fission SHA is not the current main.
2. Use the joined rows as diagnostic leads only. Inspect raw output, the
   recovered CFG, dominance/postdominance and the PreHIR/HIR transition;
   distinguish redundant representation from an actual semantic defect.
   The canonical owners are `fission-midend-structuring` and
   `fission-midend-normalize` (see [the project map](../PROJECT_MAP.md)).
3. Establish the same invariant on independent functions from at least two
   programs and mixed optimization levels, including outside the sample.
   Fill the [change proposal](../templates/DECOMPILER_CHANGE_PROPOSAL.md)
   before changing production recovery code. Do not optimize to sample tags,
   node counts or peer pseudocode.
4. Add synthetic positive and negative controls at the owning crate and run
   its regression suite. Establish semantic equivalence using the documented
   verification path; record checked runs and unresolved outcomes.
5. Use the [FreshBench quality loop](../BENCHMARK_FRESHBENCH.md) for the
   same-condition sample go/stop check and, on an approved remote runner, whole
   M1 for any quality claim. Compare output hashes before scores and retain
   failure counts, exact/bounded GED, total/mean distance and timings.

No fresh main sweep, verification verdict, root-cause proof, production change
or quality improvement is claimed by this report.
