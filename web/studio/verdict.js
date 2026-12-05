// The headline over every tier of a `verify --json` answer. Pure: no DOM and
// no words, so `verdict.test.mjs` runs it under node and the page renders it
// in any language: each part is a message key from i18n.js and its values.
//
// No tier outranks a disagreement. The ground-truth tier samples inputs and
// can miss the one a solver counterexample names, so "Equivalent on N runs"
// is shown only when no tier diverged or found a suspect call.

// The i18n key of each tier's name.
export const TIER_KEYS = {
  ground_truth: "tier.ground_truth",
  symbolic: "tier.symbolic",
  concrete: "tier.concrete",
};

const DISAGREES = new Set(["diverged", "suspect"]);
const ORDER = ["ground_truth", "symbolic", "concrete"];

// A result as it is shown: `null` for no value (the page translates it).
const show = (value) => (value === null || value === undefined ? null : String(value));

// [key, params] naming a tier: a known one by its key, another by its own name.
export const tierName = (key) => (TIER_KEYS[key] ? [TIER_KEYS[key], {}] : ["tier.other", { name: key }]);

function evidence(key, tier) {
  const first = tier.counterexamples?.[0];
  if (key === "ground_truth" && first) {
    return [
      "verdict.evidence.run",
      {
        run: first.run,
        args: JSON.stringify(first.args),
        machine: show(first.emulator_result),
        decompiled: show(first.hir_result),
        detail: first.detail ?? "",
      },
    ];
  }
  if (key === "symbolic" && first) {
    return ["verdict.evidence.solver", { args: JSON.stringify(first.args) }];
  }
  return ["verdict.evidence.text", { text: tier.reason || tier.detail || "" }];
}

// { kind: "equivalent" | "diverged" | "unknown", title: [key, params], details: [[key, params], ...] }
// A `{tier}` param is itself [key, params].
export function headline(tiers) {
  tiers = tiers ?? {};
  const keys = [...ORDER.filter((k) => k in tiers), ...Object.keys(tiers).filter((k) => !ORDER.includes(k))];
  const disagreeing = keys.filter((k) => DISAGREES.has(tiers[k]?.category));
  const gt = tiers.ground_truth;

  if (disagreeing.length) {
    const key = disagreeing[0];
    const tier = tiers[key];
    const title = tier.category === "suspect" ? "verdict.suspect" : "verdict.diverged";
    const details = [["verdict.in_tier", { tier: tierName(key), evidence: evidence(key, tier) }]];
    const others = disagreeing.slice(1);
    if (others.length) details.push(["verdict.also", { tiers: others.map(tierName) }]);
    if (gt?.category === "equivalent" && key !== "ground_truth") {
      details.push(["verdict.sampled_missed", { checked: gt.checked }]);
    }
    return { kind: "diverged", title: [title, { tier: tierName(key) }], details };
  }
  if (!gt) {
    return { kind: "unknown", title: ["verdict.no_ground_truth", {}], details: [] };
  }
  if (gt.category === "equivalent") {
    const planned = gt.denominators?.planned_runs;
    const details = [["verdict.equivalent_detail", { checked: gt.checked }]];
    if (planned > gt.checked) details.push(["verdict.unchecked", { count: planned - gt.checked }]);
    return {
      kind: "equivalent",
      title: ["verdict.equivalent", { checked: gt.checked, planned: planned ?? "?" }],
      details,
    };
  }
  return {
    kind: "unknown",
    title: ["verdict.unknown", { category: gt.category }],
    details: [["verdict.evidence.text", { text: gt.reason || gt.detail || "" }]],
  };
}
