// node --test web/studio/i18n.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { LANGUAGES, STRINGS, pickLanguage, placeholders, translate } from "./i18n.js";

const here = (name) => readFileSync(new URL(`./${name}`, import.meta.url), "utf8");
const en = STRINGS.en;

test("every language defines exactly the keys English defines", () => {
  assert.deepEqual(
    LANGUAGES.map((l) => l.code),
    Object.keys(STRINGS),
  );
  const english = Object.keys(en).sort();
  for (const { code } of LANGUAGES) {
    const keys = Object.keys(STRINGS[code]).sort();
    assert.deepEqual(
      keys.filter((k) => !(k in en)),
      [],
      `${code} has keys English lacks`,
    );
    assert.deepEqual(
      english.filter((k) => !(k in STRINGS[code])),
      [],
      `${code} lacks keys English has`,
    );
  }
});

test("every translation takes the same placeholders as English", () => {
  for (const { code } of LANGUAGES) {
    for (const [key, template] of Object.entries(STRINGS[code])) {
      assert.deepEqual(placeholders(template), placeholders(en[key]), `${code} ${key}`);
      assert.ok(template.trim().length > 0, `${code} ${key} is empty`);
    }
  }
});

// The module's emulator ops, which share the `emu.` prefix with messages.
const OPS = new Set(
  ["create", "state", "step", "step_over", "reverse_step", "continue", "run_until", "seek"]
    .concat(["read_regs", "read_mem", "set_reg", "write_mem", "set_breakpoint", "remove_breakpoint"])
    .map((op) => `emu.${op}`),
);

// The message keys the page names: data-i18n* attributes, and string
// literals in the scripts' code (not comments) that look like a key
// ("namespace.word...").
function keysInUse() {
  const namespaces = new Set(Object.keys(en).map((k) => k.split(".")[0]));
  const keys = new Set();
  for (const m of here("index.html").matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)) keys.add(m[1]);
  for (const file of ["app.js", "verdict.js", "bundle.js"]) {
    const code = here(file)
      .split("\n")
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n");
    for (const m of code.matchAll(/["'`]([a-z_]+(?:\.[a-z_0-9]+)+)["'`]/g)) {
      const key = m[1];
      if (!namespaces.has(key.split(".")[0])) continue;
      if (/\.(elf|json|js|wasm|exe|html)$/.test(key)) continue; // file names
      if (OPS.has(key) && !(key in en)) continue;
      keys.add(key);
    }
  }
  return [...keys].sort();
}

test("every key the page names is defined", () => {
  const used = keysInUse();
  assert.ok(used.length > 100, `found only ${used.length} keys in use`);
  assert.deepEqual(
    used.filter((k) => !(k in en)),
    [],
  );
});

test("the language is the query, then the saved choice, then the browser's, then English", () => {
  assert.equal(pickLanguage({ query: "ja", saved: "ko", preferred: ["zh-CN"] }), "ja");
  assert.equal(pickLanguage({ query: "xx", saved: "ko", preferred: ["ja"] }), "ko");
  assert.equal(pickLanguage({ preferred: ["fr-FR", "ko-KR", "en"] }), "ko");
  assert.equal(pickLanguage({ preferred: ["ja-JP"] }), "ja");
  assert.equal(pickLanguage({ preferred: ["zh"] }), "zh-CN");
  assert.equal(pickLanguage({ preferred: ["zh-Hans-CN"] }), "zh-CN");
  assert.equal(pickLanguage({ preferred: ["zh-SG"] }), "zh-CN");
  // Traditional Chinese is not given the Simplified table.
  assert.equal(pickLanguage({ preferred: ["zh-TW", "ja"] }), "ja");
  assert.equal(pickLanguage({ preferred: ["zh-Hant-HK"] }), "en");
  assert.equal(pickLanguage({ preferred: ["de", "fr"] }), "en");
  assert.equal(pickLanguage(), "en");
  assert.equal(pickLanguage({ saved: "ZH-cn" }), "zh-CN");
});

test("messages take values, nested messages and lists", () => {
  assert.equal(translate("en", "wb.patches", { count: 2 }), "Patches: 2");
  assert.equal(translate("ko", "wb.patches", { count: 2 }), "패치: 2");
  // A value that is itself a message is translated in the same language.
  assert.equal(
    translate("ja", "verdict.diverged", { tier: ["tier.symbolic", {}] }),
    "Diverged: Symbolic（ソルバ）",
  );
  assert.equal(
    translate("en", "verdict.also", { tiers: [["tier.symbolic", {}], ["tier.other", { name: "x" }]] }),
    "Also disagreeing: Symbolic (solver), x.",
  );
  assert.equal(
    translate("zh-CN", "verdict.also", { tiers: [["tier.symbolic", {}], ["tier.concrete", {}]] }),
    "其他不一致的层：Symbolic（求解器）、Concrete（IR 解释器）。",
  );
  assert.match(translate("en", "emu.set_ok", { name: "rax", value: null }), /to no value\./);
  // A missing value is left visible rather than dropped.
  assert.equal(translate("en", "wb.patches", {}), "Patches: {count}");
  // An unknown language reads English; an unknown key reads as itself.
  assert.equal(translate("xx", "tab.functions"), "Functions");
  assert.equal(translate("en", "no.such.key"), "no.such.key");
});

test("output names stay as the module gives them", () => {
  // Verdict categories and the command name are not translated.
  for (const { code } of LANGUAGES) {
    assert.match(STRINGS[code]["verdict.equivalent"], /equivalent/i);
    assert.match(STRINGS[code]["verdict.diverged"], /^Diverged/);
    assert.match(STRINGS[code]["patch.checks"], /fission_cli patch/);
    assert.match(STRINGS[code]["project.cli_note"], /fission_cli db/);
  }
});
