// node --test web/studio/verdict.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { headline } from "./verdict.js";
import { translate } from "./i18n.js";

// The headline as the page shows it in English.
function english(tiers) {
  const h = headline(tiers);
  return {
    kind: h.kind,
    title: translate("en", ...h.title),
    detail: h.details.map(([key, params]) => translate("en", key, params)).join(" "),
  };
}

const equivalentRuns = { category: "equivalent", checked: 253, denominators: { planned_runs: 256 } };

test("ground truth alone equivalent: the run count is the headline", () => {
  const h = english({ ground_truth: equivalentRuns, symbolic: { category: "unsupported", reason: "loop" } });
  assert.equal(h.kind, "equivalent");
  assert.equal(h.title, "Equivalent on 253 of 256 runs");
  assert.match(h.detail, /not a proof/);
  assert.match(h.detail, /3 runs could not be checked/);
});

test("a solver counterexample outranks sampled agreement", () => {
  const h = english({
    ground_truth: equivalentRuns,
    symbolic: { category: "diverged", counterexamples: [{ args: [7, -1] }] },
  });
  assert.equal(h.kind, "diverged");
  assert.equal(h.title, "Diverged: Symbolic (solver)");
  assert.match(h.detail, /\[7,-1\]/);
  assert.match(h.detail, /ground-truth tier agreed on its 253 sampled runs/);
});

test("a concrete-tier suspect is not shown as equivalent", () => {
  const h = english({
    ground_truth: equivalentRuns,
    concrete: { category: "suspect", reason: "an argument differs at a call" },
  });
  assert.equal(h.kind, "diverged");
  assert.equal(h.title, "Suspect, a call argument differs: Concrete (IR interpreter)");
  assert.match(h.detail, /an argument differs at a call/);
});

test("ground truth diverged names its run and every other disagreeing tier", () => {
  const h = english({
    ground_truth: {
      category: "diverged",
      counterexamples: [{ run: 0, args: [0], emulator_result: 1, hir_result: null, detail: "read of undeclared variable" }],
    },
    concrete: { category: "diverged", reason: "x" },
  });
  assert.equal(h.title, "Diverged: Ground truth (emulator)");
  assert.match(h.detail, /Run 0, arguments \[0\]: the machine code gave 1, the decompiled code gave no value/);
  assert.match(h.detail, /Also disagreeing: Concrete \(IR interpreter\)/);
});

test("inconclusive ground truth with no disagreement is unknown", () => {
  const h = english({ ground_truth: { category: "inconclusive", reason: "both sides read undefined state" } });
  assert.equal(h.kind, "unknown");
  assert.equal(h.title, "Unknown (inconclusive)");
});

test("an unknown tier is named by its own key", () => {
  const h = english({ ground_truth: equivalentRuns, future_tier: { category: "diverged", reason: "r" } });
  assert.equal(h.title, "Diverged: future_tier");
});

test("the headline reads in every language without English left over", () => {
  const h = headline({ ground_truth: equivalentRuns });
  assert.equal(translate("ko", ...h.title), "256회 중 253회 실행에서 equivalent");
  assert.equal(translate("ja", ...h.title), "256 回中 253 回の実行で equivalent");
  assert.equal(translate("zh-CN", ...h.title), "256 次中有 253 次运行 equivalent");
});
