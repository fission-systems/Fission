// The headline over every tier of a `verify --json` answer. Pure: no DOM, so
// `verdict.test.mjs` runs it under node.
//
// No tier outranks a disagreement. The ground-truth tier samples inputs and
// can miss the one a solver counterexample names, so "Equivalent on N runs"
// is shown only when no tier diverged or found a suspect call.

export const TIER_NAMES = {
  ground_truth: "Ground truth (emulator)",
  symbolic: "Symbolic (solver)",
  concrete: "Concrete (IR interpreter)",
};

const DISAGREES = new Set(["diverged", "suspect"]);
const ORDER = ["ground_truth", "symbolic", "concrete"];

const show = (value) => (value === null || value === undefined ? "no value" : String(value));

function evidence(key, tier) {
  const first = tier.counterexamples?.[0];
  if (key === "ground_truth" && first) {
    return (
      `Run ${first.run}, arguments ${JSON.stringify(first.args)}: the machine code gave ${show(first.emulator_result)}, ` +
      `the decompiled code gave ${show(first.hir_result)}. ${first.detail ?? ""}`.trimEnd()
    );
  }
  if (key === "symbolic" && first) {
    return `The solver found arguments ${JSON.stringify(first.args)} on which the two differ.`;
  }
  return tier.reason || tier.detail || "";
}

// { kind: "equivalent" | "diverged" | "unknown", title, detail }
export function headline(tiers) {
  tiers = tiers ?? {};
  const keys = [...ORDER.filter((k) => k in tiers), ...Object.keys(tiers).filter((k) => !ORDER.includes(k))];
  const disagreeing = keys.filter((k) => DISAGREES.has(tiers[k]?.category));
  const gt = tiers.ground_truth;

  if (disagreeing.length) {
    const key = disagreeing[0];
    const tier = tiers[key];
    const name = TIER_NAMES[key] ?? key;
    const what = tier.category === "suspect" ? "Suspect: a call argument differs" : "Diverged";
    const others = disagreeing.slice(1).map((k) => TIER_NAMES[k] ?? k);
    let detail = `${name}: ${evidence(key, tier)}`;
    if (others.length) detail += ` Also disagreeing: ${others.join(", ")}.`;
    if (gt?.category === "equivalent" && key !== "ground_truth") {
      detail += ` The ground-truth tier agreed on its ${gt.checked} sampled runs; they did not include this input.`;
    }
    return { kind: "diverged", title: `${what} — ${name}`, detail };
  }
  if (!gt) {
    return { kind: "unknown", title: "Unknown: the ground-truth tier did not run", detail: "" };
  }
  if (gt.category === "equivalent") {
    const planned = gt.denominators?.planned_runs;
    let detail =
      `The decompiled code returned what the machine code returned on all ${gt.checked} checked runs. ` +
      "This is evidence from those runs, not a proof.";
    if (planned > gt.checked) detail += ` ${planned - gt.checked} runs could not be checked (see below).`;
    return { kind: "equivalent", title: `Equivalent on ${gt.checked} of ${planned ?? "?"} runs`, detail };
  }
  return { kind: "unknown", title: `Unknown (${gt.category})`, detail: gt.reason || gt.detail || "" };
}
