// Fission Studio: a browser workbench over the fission-wasm module.
//
// Every answer shown is the JSON the module returns, which is the payload
// `fission_cli <command> --json` prints for the same request. This file lays
// answers out and assembles requests; it decides nothing about the binary.
// Offsets, refusals, project edits and the undo journal come from the
// module (crates/fission-wasm/README.md).

import { headline } from "./verdict.js";
import { decompilable } from "./functions.js";
import { tokenize } from "./highlight.js";
import { LANGUAGES, pickLanguage, translate } from "./i18n.js";
import * as bundles from "./bundle.js";

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
};

// ── Storage (may be unavailable: private windows, disabled storage) ──────────

const store = {
  get(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(key, value);
      return true;
    } catch {
      return false;
    }
  },
  remove(key) {
    try {
      localStorage.removeItem(key);
    } catch {
      // nothing to remove
    }
  },
};
const LANG_KEY = "fission-studio:lang";
const THEME_KEY = "fission-studio:theme";
const bundleKey = (sha) => `fission-studio:bundle:${sha}`;

// ── Language ─────────────────────────────────────────────────────────────────

let lang = pickLanguage({
  query: new URLSearchParams(location.search).get("lang"),
  saved: store.get(LANG_KEY),
  preferred: navigator.languages?.length ? navigator.languages : [navigator.language],
});
const t = (key, params) => translate(lang, key, params);

for (const { code, name } of LANGUAGES) $("lang").append(el("option", { value: code }, name));
$("lang").addEventListener("change", (event) => {
  lang = event.target.value;
  store.set(LANG_KEY, lang);
  const url = new URL(location.href);
  if (url.searchParams.has("lang")) {
    url.searchParams.set("lang", lang);
    history.replaceState(null, "", url);
  }
  applyLanguage();
});

// Static text from `data-i18n*` attributes, then every dynamic part again.
function applyLanguage() {
  document.documentElement.lang = lang;
  $("lang").value = lang;
  document.title = t("app.title");
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) node.placeholder = t(node.dataset.i18nPlaceholder);
  for (const node of document.querySelectorAll("[data-i18n-aria-label]")) node.setAttribute("aria-label", t(node.dataset.i18nAriaLabel));
  renderTheme();
  renderStatus();
  renderFileChip();
  renderEmuIntro();
  renderStop();
  renderProject();
  renderPatches();
  renderSaveState();
  renderRestoreBanner();
  renderSelection();
  if (view.verify) renderVerify();
  if (app.current) $("function-heading").textContent = app.current.name;
}

// ── Theme ────────────────────────────────────────────────────────────────────

const THEMES = ["auto", "light", "dark"];
let theme = THEMES.includes(store.get(THEME_KEY)) ? store.get(THEME_KEY) : "auto";
function renderTheme() {
  if (theme === "auto") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
  $("theme").textContent = t(`theme.${theme}`);
}
$("theme").addEventListener("click", () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  store.set(THEME_KEY, theme);
  renderTheme();
});

// ── Status line ──────────────────────────────────────────────────────────────

let status = { key: "module.loading", params: {}, error: false };
function setStatus(key, params = {}, error = false) {
  status = { key, params, error };
  renderStatus();
}
function renderStatus() {
  $("status").textContent = t(status.key, status.params);
  $("status").classList.toggle("error", status.error);
  $("status").title = $("status").textContent;
}
$("log-toggle").addEventListener("click", () => {
  const box = $("log-box");
  box.hidden = !box.hidden;
  $("log-toggle").setAttribute("aria-expanded", String(!box.hidden));
});

const ms = (time) => (time >= 1000 ? `${(time / 1000).toFixed(1)} s` : `${Math.round(time)} ms`);
const mb = (bytes) => (bytes / 1e6).toFixed(1);
const hex = (n) => "0x" + n.toString(16);
const toBig = (address) => BigInt(address);

// ── The module ───────────────────────────────────────────────────────────────

let nextId = 1;
const waiting = new Map();
let moduleReady = false;
let worker = null;
let onModuleReady = () => {};
let restarting = false; // Cancel is replacing the worker and reloading the file
let loadingFile = false;
let selection = 0; // bumped on every pick and load, so a late answer for an old one is dropped

function setProgress(fraction) {
  const value = Math.max(0, Math.min(1, fraction));
  $("rule").firstElementChild.style.width = `${(value * 100).toFixed(1)}%`;
  $("rule").setAttribute("aria-valuenow", String(Math.round(value * 100)));
}

function startWorker() {
  worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  const ready = new Promise((resolve) => (onModuleReady = resolve));
  worker.onmessage = ({ data }) => {
    if (data.log !== undefined) {
      $("log-box").textContent += data.log + "\n";
    } else if (data.progress) {
      const { loaded, total } = data.progress;
      if (total) {
        setProgress(loaded / total);
        setStatus("module.downloading", { loaded: mb(loaded), total: mb(total) });
      } else {
        // Unknown total (a compressed response): creep towards the end.
        setProgress(1 - Math.exp(-loaded / 15e6));
        setStatus("module.downloading_unknown", { loaded: mb(loaded) });
      }
    } else if (data.compiling) {
      setStatus("module.compiling");
    } else if (data.ready) {
      moduleReady = true;
      setProgress(1);
      $("rule").classList.add("done");
      for (const button of document.querySelectorAll("[data-sample]")) button.disabled = false;
      onModuleReady(data);
    } else if (data.fatal) {
      setStatus("module.failed", { error: data.fatal }, true);
    } else {
      waiting.get(data.id)?.(data);
      waiting.delete(data.id);
      $("cancel").hidden = restarting || waiting.size === 0;
    }
  };
  return ready;
}

startWorker().then((data) => setStatus("module.ready", { size: mb(data.bytes) }));

// One request; resolves with { response, raw, ms }. `data` is transferred.
function call(request, data) {
  const id = nextId++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    $("cancel").hidden = restarting;
    worker.postMessage({ id, request, data }, data ? [data] : []);
  });
}
// The `result`, or throws an Error carrying the module's message.
async function ask(request) {
  const { response } = await call(request);
  if (response.status !== "ok") throw new Error(response.error);
  return response.result;
}

// Cancel: the module runs one request at a time on the worker's only thread,
// so the way to stop a long verify or emulator run is to end the worker. A
// fresh one loads the same file again and gets back the project and the
// patches as they were.
$("cancel").addEventListener("click", async () => {
  if (restarting) return;
  restarting = true;
  const stoppedLoad = loadingFile;
  loadingFile = false;
  const keep = app.file && !stoppedLoad ? currentBundle() : null;
  worker.terminate();
  moduleReady = false;
  selection++;
  for (const resolve of waiting.values()) resolve({ response: { status: "error", error: "cancelled" }, raw: "", ms: 0 });
  waiting.clear();
  $("cancel").hidden = true;
  $("workbench").inert = true;
  resetEmulator();
  setStatus("status.cancelled");
  setProgress(0);
  $("rule").classList.remove("done");
  try {
    await startWorker();
    if (!keep) {
      const name = app.file?.name ?? "";
      app.file = null;
      showLanding();
      setStatus("status.stopped_load", { name });
      return;
    }
    await open(app.file.name, app.file.bytes.slice(0), { restore: keep });
  } finally {
    restarting = false;
    $("workbench").inert = false;
  }
});

// ── State ────────────────────────────────────────────────────────────────────

const app = {
  file: null, // { name, bytes } as dropped
  info: null,
  sha256: "", // of the file as dropped
  pointerBytes: 8,
  functions: [],
  current: null, // the picked `list` entry
  selected: null, // the address picked in the disassembly (a "0x…" string)
  project: null, // `db.show`
  history: null, // `db.history`
  projectText: null, // `db.export` text
  patches: [], // `patches` op list
  patchedSha: "",
  savedAt: null,
  restoreOffer: null, // a saved bundle for this file, until restored or discarded
};
const view = { verify: null, lines: [], rows: [] };

// The Studio bundle of what is open now (bundle.js).
function currentBundle() {
  return bundles.makeBundle({
    name: app.file.name,
    sha256: app.sha256,
    size: app.file.bytes.byteLength,
    patches: app.patches,
    projectText: app.projectText,
  });
}

// ── Opening a file ───────────────────────────────────────────────────────────

const MAX_BYTES = 64 * 1024 * 1024;

async function open(name, buffer, { restore = null } = {}) {
  if (!moduleReady || (restarting && !restore)) {
    setStatus("status.busy_module");
    return;
  }
  if (buffer.byteLength > MAX_BYTES) {
    setStatus("status.too_big", { name, size: (buffer.byteLength / 1e6).toFixed(0) }, true);
    return;
  }
  const mine = ++selection;
  app.file = { name, bytes: buffer.slice(0) };
  setStatus("status.loading", { name });
  loadingFile = !restore;
  try {
    const loaded = await call({ op: "load", name }, buffer);
    if (mine !== selection) return;
    if (loaded.response.status !== "ok") {
      setStatus("status.load_failed", { name, error: loaded.response.error }, true);
      return;
    }
    app.info = loaded.response.result;
    app.pointerBytes = app.info.bits === 32 ? 4 : 8;
    const patches = await ask({ op: "patches" });
    app.sha256 = patches.original_sha256;
    app.current = null;
    app.selected = null;
    view.verify = null;
    resetEmulator();
    if (restore) await restoreBundle(restore, { quiet: true });
    await refreshPatches();
    await refreshProject();
    await refreshFunctions();
    if (mine !== selection) return;
    showWorkbench();
    setStatus(restore ? "status.cancelled_reloaded" : "status.loaded", {
      name,
      shape: shape(app.info),
      count: app.functions.length,
      time: ms(loaded.ms),
    });
    offerRestore(restore);
    const first = preferredFunction(app.functions);
    if (first) pick(first);
  } catch (error) {
    if (mine === selection) setStatus("status.load_failed", { name, error: error.message }, true);
  } finally {
    if (mine === selection) loadingFile = false;
  }
}

const shape = (info) => [info.format, info.arch, info.bits && `${info.bits}-bit`].filter(Boolean).join(", ");

// The function a visitor most likely wants to see first.
function preferredFunction(functions) {
  for (const name of ["main", "main.main", "_main", "WinMain", "wmain"]) {
    const f = functions.find((g) => g.name === name);
    if (f) return f;
  }
  return functions.find((f) => f.kind !== "entry") ?? functions[0];
}

function showWorkbench() {
  $("landing").hidden = true;
  $("workbench").hidden = false;
  $("open-another").hidden = false;
  renderFileChip();
  // The landing page was scrolled to reach a sample or the drop zone.
  window.scrollTo(0, 0);
}

function showLanding() {
  $("landing").hidden = false;
  $("workbench").hidden = true;
  $("open-another").hidden = true;
  $("file-chip").hidden = true;
}

$("open-another").addEventListener("click", () => {
  if (restarting) return;
  selection++;
  showLanding();
  setStatus("module.ready_again");
});

function renderFileChip() {
  if (!app.file || !app.info) return;
  $("file-chip").hidden = false;
  $("file-name").textContent = app.file.name;
  $("file-name").title = `SHA-256 ${app.sha256}`;
  $("file-shape").textContent = shape(app.info);
  $("file-patches").hidden = app.patches.length === 0;
  $("file-patches").textContent = t("wb.patches", { count: app.patches.length });
}

$("file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (file) open(file.name, await file.arrayBuffer());
  event.target.value = "";
});

const SAMPLES = {
  c: { url: "sample.elf", name: "ground_truth_fixture.elf" },
  go: { url: "sample-go.elf", name: "go_hello_linux_amd64.elf" },
};
for (const button of document.querySelectorAll("[data-sample]")) {
  button.addEventListener("click", async () => {
    const sample = SAMPLES[button.dataset.sample];
    const response = await fetch(sample.url);
    if (!response.ok) {
      setStatus("status.sample_failed", { status: response.status }, true);
      return;
    }
    open(sample.name, await response.arrayBuffer());
  });
}

const drop = $("drop");
for (const type of ["dragenter", "dragover"]) {
  drop.addEventListener(type, (event) => {
    event.preventDefault();
    drop.classList.add("over");
  });
}
for (const type of ["dragleave", "drop"]) drop.addEventListener(type, () => drop.classList.remove("over"));
drop.addEventListener("drop", async (event) => {
  event.preventDefault();
  const file = event.dataTransfer.files[0];
  if (file) open(file.name, await file.arrayBuffer());
});

// ── Tabs ─────────────────────────────────────────────────────────────────────

const TABS = ["functions", "project", "patches"];
function showTab(name) {
  for (const tab of TABS) {
    $(`tab-${tab}`).setAttribute("aria-selected", String(tab === name));
    $(`panel-${tab}`).hidden = tab !== name;
  }
}
for (const tab of TABS) $(`tab-${tab}`).addEventListener("click", () => showTab(tab));

// ── Function list ────────────────────────────────────────────────────────────

async function refreshFunctions() {
  const listed = await ask({ op: "list" });
  app.functions = listed.filter(decompilable);
  if (app.current) app.current = app.functions.find((f) => f.address === app.current.address) ?? app.current;
  showFunctions();
}

function showFunctions() {
  const named = new Set(Object.keys(app.project?.names ?? {}));
  const list = $("functions");
  list.replaceChildren();
  const query = $("filter").value.trim().toLowerCase();
  for (const f of app.functions) {
    const button = el(
      "button",
      { type: "button", dataset: { address: f.address, search: `${f.name} ${f.address}`.toLowerCase() } },
      el("span", { class: "addr" }, f.address),
      el("span", { class: named.has(f.address) ? "name user" : "name" }, f.name),
    );
    if (app.current?.address === f.address) button.setAttribute("aria-current", "true");
    button.addEventListener("click", () => pick(f));
    const item = el("li", {}, button);
    item.hidden = query !== "" && !button.dataset.search.includes(query);
    list.append(item);
  }
}

$("filter").addEventListener("input", (event) => {
  const query = event.target.value.trim().toLowerCase();
  for (const button of $("functions").querySelectorAll("button")) {
    button.parentElement.hidden = query !== "" && !button.dataset.search.includes(query);
  }
});

// ── Picking a function: decomp, disassembly, verify ──────────────────────────

async function pick(f, { verify = true } = {}) {
  if (restarting) return;
  const mine = ++selection;
  app.current = f;
  for (const other of $("functions").querySelectorAll("button[aria-current]")) other.removeAttribute("aria-current");
  $("functions").querySelector(`button[data-address="${f.address}"]`)?.setAttribute("aria-current", "true");
  $("function-heading").textContent = f.name;
  if (app.selected === null || !inFunction(app.selected, f)) app.selected = null;
  renderProject();
  renderSelection();
  resetEmulator();
  $("emu-start").disabled = false;
  $("verify-run").disabled = true;
  $("code-empty").hidden = true;
  $("code").hidden = false;
  $("code").textContent = t("code.decompiling");
  $("decomp-time").textContent = "";

  const [decomp, disasm] = [await call({ op: "decomp", address: f.address }), await disassemble(f)];
  if (mine !== selection) return;
  showDisasm(disasm);
  showCode(decomp);
  $("decomp-time").textContent = t("code.time", { time: ms(decomp.ms) });
  if (verify) await runVerify(f, mine);
  else $("verify-run").disabled = false;
}

function inFunction(address, f) {
  const a = toBig(address);
  const start = toBig(f.address);
  return a >= start && (f.size ? a < start + BigInt(f.size) : a === start);
}

// The function's instructions: as many as its size could hold, cut at its end.
async function disassemble(f) {
  const count = f.size > 0 ? Math.min(f.size, 1000) : 64;
  let answer = await call({ op: "disasm", address: f.address, count });
  if (answer.response.status !== "ok" && count > 16) answer = await call({ op: "disasm", address: f.address, count: 16 });
  if (answer.response.status !== "ok") return { error: answer.response.error, rows: [] };
  const end = f.size > 0 ? toBig(f.address) + BigInt(f.size) : null;
  return { rows: answer.response.result.filter((row) => end === null || toBig(row.address) < end) };
}

function showCode({ response }) {
  const code = $("code");
  code.replaceChildren();
  view.lines = [];
  if (response.status !== "ok") {
    code.textContent = t("code.failed", { error: response.error });
    return;
  }
  const row = response.result?.[0];
  if (!row?.code) {
    code.textContent = JSON.stringify(response.result, null, 2);
    return;
  }
  // line_mappings: 1-based line numbers of `code` -> instruction addresses.
  const byLine = new Map();
  for (const mapping of row.line_mappings ?? []) {
    byLine.set(mapping.line_number, (mapping.addresses ?? []).map((a) => hex(BigInt(a))));
  }
  const lines = row.code.replace(/\n$/, "").split("\n");
  lines.forEach((text, index) => {
    const addresses = byLine.get(index + 1) ?? [];
    const line = el("span", { class: addresses.length ? "line mapped" : "line" }, el("span", { class: "ln" }, String(index + 1)));
    for (const token of tokenize(text)) line.append(token.kind ? el("span", { class: `tok-${token.kind}` }, token.text) : token.text);
    line.append("\n");
    if (addresses.length) {
      line.addEventListener("click", () => highlight({ addresses, line: index }));
      line.title = addresses.join(" ");
    }
    view.lines.push({ node: line, addresses });
    code.append(line);
  });
}

function showDisasm({ rows, error }) {
  const body = $("disasm");
  body.replaceChildren();
  view.rows = [];
  if (error) {
    body.append(el("tr", {}, el("td", {}, t("disasm.failed", { address: app.current?.address ?? "", error }))));
    return;
  }
  for (const row of rows) {
    const tr = el(
      "tr",
      { dataset: { address: row.address } },
      el("td", { class: "a" }, row.address),
      el("td", { class: "b" }, row.bytes ?? ""),
      el("td", {}, row.instruction ?? ""),
    );
    tr.addEventListener("click", () => {
      select(row.address);
      highlight({ address: row.address });
    });
    view.rows.push({ node: tr, address: row.address, bytes: (row.bytes ?? "").split(" ").filter(Boolean).length });
    body.append(tr);
  }
  markRows();
}

// Breakpoints, patched bytes and the emulator's pc on the disassembly.
function markRows() {
  const bps = new Set(app.project?.breakpoints ?? []);
  const patched = app.patches.map((p) => {
    const start = toBig(p.address);
    return [start, start + BigInt(p.after.split(" ").length)];
  });
  for (const row of view.rows) {
    const start = toBig(row.address);
    const end = start + BigInt(Math.max(row.bytes, 1));
    row.node.classList.toggle("pc", emu.pcValue === row.address);
    row.node.classList.toggle("sel", app.selected === row.address);
    const first = row.node.firstElementChild;
    first.classList.toggle("bp", bps.has(row.address));
    first.textContent = (bps.has(row.address) ? "● " : "") + row.address;
    row.node.children[1].classList.toggle("patched", patched.some(([a, b]) => start < b && a < end));
  }
}

// Line <-> instruction cross-highlighting.
function highlight({ addresses = null, address = null, line = null }) {
  const set = new Set(addresses ?? [address]);
  let firstRow = null;
  for (const row of view.rows) {
    const on = set.has(row.address);
    row.node.classList.toggle("hl", on);
    if (on && !firstRow) firstRow = row.node;
  }
  let firstLine = null;
  view.lines.forEach((entry, index) => {
    const on = line !== null ? index === line : entry.addresses.some((a) => set.has(a));
    entry.node.classList.toggle("hl", on);
    if (on && !firstLine) firstLine = entry.node;
  });
  if (line !== null) firstRow?.scrollIntoView({ block: "nearest" });
  else firstLine?.scrollIntoView({ block: "nearest" });
}

// The address picked in the disassembly feeds the patch form and the
// breakpoint button.
function select(address) {
  app.selected = address;
  $("patch-address").value = address;
  $("bp-address").value = address;
  renderSelection();
  markRows();
}

function renderSelection() {
  $("disasm-selected").textContent = app.selected ? t("disasm.selected", { address: app.selected }) : "";
  const button = $("bp-from-selection");
  button.disabled = !app.selected;
  const has = app.selected && (app.project?.breakpoints ?? []).includes(app.selected);
  button.textContent = app.selected
    ? t(has ? "project.remove_bp" : "project.add_bp", { address: app.selected })
    : t("project.pick_address");
}

// ── Verify ───────────────────────────────────────────────────────────────────

async function runVerify(f, mine = selection) {
  $("verify-run").disabled = true;
  $("verify-time").textContent = t("verify.running");
  setStatus("status.verifying", { fn: f.name });
  const answer = await call({ op: "verify", address: f.address });
  if (mine !== selection) return;
  $("verify-run").disabled = false;
  $("verify-time").textContent = t("verify.time", { time: ms(answer.ms) });
  setStatus("status.verified", { fn: f.name });
  view.verify = { f, ...answer };
  renderVerify();
}
$("verify-run").addEventListener("click", () => app.current && runVerify(app.current));

function renderVerify() {
  const { f, response, raw } = view.verify;
  $("verify-empty").hidden = true;
  $("verify").hidden = false;
  $("command").textContent = `fission_cli verify ${shellWord(app.file?.name ?? "")} --addr ${f.address} --json`;
  $("raw").textContent = response.status === "ok" ? prettyResult(raw) : raw;
  const verdict = $("verdict");
  const rows = $("tier-rows");
  rows.replaceChildren();
  if (response.status !== "ok") {
    verdict.className = "verdict unknown";
    verdict.replaceChildren(t("verify.not_run"), el("span", { class: "sub" }, response.error));
    return;
  }
  const tiers = response.result.tiers ?? {};
  const h = headline(tiers);
  verdict.className = `verdict ${h.kind}`;
  verdict.replaceChildren(
    t(...h.title),
    ...h.details.map(([key, params]) => el("span", { class: "sub" }, t(key, params))),
  );
  for (const [key, tier] of Object.entries(tiers)) {
    rows.append(el("tr", {}, el("th", {}, t(...tierNameOf(key))), el("td", {}, tierSummary(key, tier))));
  }
}
const tierNameOf = (key) => (["ground_truth", "symbolic", "concrete"].includes(key) ? [`tier.${key}`, {}] : ["tier.other", { name: key }]);

function tierSummary(key, tier) {
  const box = el("div", {}, el("div", {}, el("strong", {}, tier.category), tier.detail ? ` — ${tier.detail}` : ""));
  const lines = [];
  if (key === "ground_truth" && tier.denominators) {
    const d = tier.denominators;
    lines.push(
      t("tier.gt_counts", {
        checked: d.checked_runs,
        planned: d.planned_runs,
        agreed: d.agreed_runs,
        diverged: d.diverged_runs,
        native: d.native_admissible_runs,
        synthetic: d.synthetic_model_runs,
      }),
    );
  }
  if (key === "symbolic" && tier.assurance) lines.push(t("tier.assurance", { band: tier.assurance.band }));
  for (const effect of tier.unresolved_effects ?? []) lines.push(t("tier.unmodelled", { kind: effect.kind, text: effect.description }));
  for (const assumption of tier.assumptions ?? []) lines.push(t("tier.assumes", { kind: assumption.kind, text: assumption.description }));
  for (const line of lines) box.append(el("div", { class: "note" }, line));
  return box;
}

function shellWord(word) {
  return /^[\w.\/-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;
}

// The `result` of a raw answer, indented. Re-indents the module's own text
// instead of re-serialising a parsed object: the seed is a 64-bit integer,
// and JSON.parse would round it.
function prettyResult(raw) {
  const prefix = '{"status":"ok","result":';
  const text = raw.startsWith(prefix) && raw.endsWith("}") ? raw.slice(prefix.length, -1) : raw;
  let out = "";
  let depth = 0;
  let inString = false;
  const newline = () => "\n" + "  ".repeat(depth);
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i];
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
      out += c;
    } else if (c === "{" || c === "[") {
      const empty = text[i + 1] === (c === "{" ? "}" : "]");
      if (empty) out += c + text[++i];
      else {
        depth++;
        out += c + newline();
      }
    } else if (c === "}" || c === "]") {
      depth--;
      out += newline() + c;
    } else if (c === ",") out += "," + newline();
    else if (c === ":") out += ": ";
    else out += c;
  }
  return out;
}

// ── Project (the analysis project of `fission_cli db`) ───────────────────────

async function refreshProject() {
  app.project = await ask({ op: "db.show" });
  app.history = await ask({ op: "db.history" });
  app.projectText = (await ask({ op: "db.export" })).text;
  renderProject();
}

function renderProject() {
  const project = app.project;
  const f = app.current;
  $("project-none").hidden = !!f;
  $("project-fn").hidden = !f;
  if (f && project) {
    $("project-fn-heading").textContent = t("project.function_at", { address: f.address });
    if (document.activeElement !== $("fn-name")) $("fn-name").value = f.name;
    if (document.activeElement !== $("fn-sig")) $("fn-sig").value = signatureText(project.signatures?.[f.address]);
    if (document.activeElement !== $("fn-note")) $("fn-note").value = project.comments?.[f.address]?.text ?? "";
  } else {
    $("project-fn-heading").textContent = t("project.function");
  }
  const list = $("decisions");
  list.replaceChildren();
  if (!project) return;
  const items = [];
  for (const [address, name] of Object.entries(project.names ?? {})) items.push(["name", address, name, "db.rm-name"]);
  for (const [address, sig] of Object.entries(project.signatures ?? {})) items.push(["sig", address, signatureText(sig), "db.rm-sig"]);
  for (const [address, note] of Object.entries(project.comments ?? {})) items.push(["note", address, note.text, "db.rm-note"]);
  for (const address of project.breakpoints ?? []) items.push(["bp", address, "", "db.rm-bp"]);
  for (const w of project.watchpoints ?? []) {
    items.push(["watch", w.address, `${w.size} B ${w.on_read ? "r" : ""}${w.on_write === false ? "" : "w"}`, "db.rm-watch"]);
  }
  if (!items.length) list.append(el("li", { class: "empty" }, t("project.empty")));
  for (const [kind, address, text, removeOp] of items) {
    list.append(
      el(
        "li",
        {},
        el("span", { class: "kind" }, t(`project.kind.${kind}`)),
        el("span", { class: "what" }, el("span", { class: "mono" }, address), text ? ` ${text}` : ""),
        el("button", { type: "button", class: "small-button", onclick: () => dbEdit({ op: removeOp, address }) }, t("project.clear")),
      ),
    );
  }
  const history = app.history;
  const applied = history?.cursor ?? 0;
  const total = history?.revisions?.length ?? 0;
  $("db-undo").disabled = applied === 0;
  $("db-redo").disabled = applied >= total;
  $("db-revisions").textContent = t("project.revisions", { applied, undone: total - applied });
  renderSelection();
}

// `{ returns, params: [{ type, name }] }` as `fission_cli db sig` takes it.
function signatureText(sig) {
  if (!sig) return "";
  const params = (sig.params ?? []).map((p) => `${p.type ?? p.type_name ?? ""} ${p.name ?? ""}`.trim()).join(", ");
  return `${sig.returns ? sig.returns + " " : ""}(${params})`;
}

async function dbEdit(request, { redecompile = true } = {}) {
  if (restarting || !app.file) return false;
  const answer = await call(request);
  if (answer.response.status !== "ok") {
    setStatus("project.edit_failed", { error: answer.response.error }, true);
    return false;
  }
  setStatus("project.edit_ok", { op: request.op });
  await refreshProject();
  await refreshFunctions();
  autosave();
  if (redecompile && app.current) {
    $("function-heading").textContent = app.current.name;
    const mine = selection;
    const decomp = await call({ op: "decomp", address: app.current.address });
    if (mine === selection) showCode(decomp);
  }
  markRows();
  return true;
}

$("fn-rename").addEventListener("click", () => {
  const name = $("fn-name").value.trim();
  if (!app.current || !name) return;
  dbEdit({ op: "db.name", address: app.current.address, name });
});
$("fn-name").addEventListener("keydown", (event) => event.key === "Enter" && $("fn-rename").click());
$("fn-sig-set").addEventListener("click", () => {
  const signature = $("fn-sig").value.trim();
  if (!app.current) return;
  if (!signature) {
    if (app.project?.signatures?.[app.current.address]) dbEdit({ op: "db.rm-sig", address: app.current.address });
    return;
  }
  dbEdit({ op: "db.sig", address: app.current.address, signature });
});
$("fn-sig").addEventListener("keydown", (event) => event.key === "Enter" && $("fn-sig-set").click());
$("fn-note-save").addEventListener("click", () => {
  const text = $("fn-note").value.trim();
  if (!app.current) return;
  if (!text) {
    if (app.project?.comments?.[app.current.address]) dbEdit({ op: "db.rm-note", address: app.current.address }, { redecompile: false });
    return;
  }
  dbEdit({ op: "db.note", address: app.current.address, text }, { redecompile: false });
});
$("bp-from-selection").addEventListener("click", async () => {
  if (!app.selected) return;
  const has = (app.project?.breakpoints ?? []).includes(app.selected);
  const ok = await dbEdit({ op: has ? "db.rm-bp" : "db.bp", address: app.selected }, { redecompile: false });
  if (ok && emu.session) await call({ op: has ? "emu.remove_breakpoint" : "emu.set_breakpoint", address: app.selected });
});
$("db-undo").addEventListener("click", () => dbEdit({ op: "db.undo" }));
$("db-redo").addEventListener("click", () => dbEdit({ op: "db.redo" }));

// ── Saving in this browser, export and import ────────────────────────────────

function autosave() {
  if (!app.file || !app.sha256) return;
  const bundle = currentBundle();
  const nothing = bundles.decisionCount(bundle.project) === 0 && bundle.patches.length === 0 && !(app.history?.revisions?.length > 0);
  if (nothing) {
    store.remove(bundleKey(app.sha256));
    app.savedAt = null;
  } else if (store.set(bundleKey(app.sha256), JSON.stringify({ savedAt: new Date().toISOString(), bundle }))) {
    app.savedAt = new Date();
  }
  app.restoreOffer = null;
  renderRestoreBanner();
  renderSaveState();
}

function renderSaveState() {
  $("save-state").textContent = app.savedAt
    ? t("project.saved", { time: app.savedAt.toLocaleTimeString(lang) })
    : t("project.not_saved");
}

// A bundle saved earlier for this file: offered, not applied.
function offerRestore(justRestored) {
  app.restoreOffer = null;
  app.savedAt = null;
  if (!justRestored) {
    const saved = store.get(bundleKey(app.sha256));
    if (saved) {
      try {
        const { savedAt, bundle } = JSON.parse(saved);
        app.restoreOffer = { savedAt: new Date(savedAt), bundle: bundles.checkBundle(bundle) };
      } catch {
        store.remove(bundleKey(app.sha256));
      }
    }
  }
  renderRestoreBanner();
  renderSaveState();
}

function renderRestoreBanner() {
  const offer = app.restoreOffer;
  $("restore-banner").hidden = !offer;
  if (!offer) return;
  $("restore-text").textContent = t("project.restore_found", {
    decisions: bundles.decisionCount(offer.bundle.project),
    patches: offer.bundle.patches.length,
    time: offer.savedAt.toLocaleString(lang),
  });
}
$("restore-yes").addEventListener("click", async () => {
  const offer = app.restoreOffer;
  if (!offer) return;
  app.restoreOffer = null;
  renderRestoreBanner();
  await restoreBundle(offer.bundle);
});
$("restore-no").addEventListener("click", () => {
  store.remove(bundleKey(app.sha256));
  app.restoreOffer = null;
  renderRestoreBanner();
  renderSaveState();
});

// Put a bundle's project and patches on the open file: the file must be the
// one the bundle was made for (its SHA-256 as dropped). Patches are made
// again in order with the `patch` op, so with fission_cli patch's checks.
async function restoreBundle(bundle, { quiet = false } = {}) {
  if (bundle.binary.sha256 !== app.sha256) {
    setStatus("project.wrong_file", { expected: bundle.binary.sha256.slice(0, 12), actual: app.sha256.slice(0, 12) }, true);
    return false;
  }
  const failures = [];
  await call({ op: "reset" });
  const text = bundles.projectText(bundle);
  if (text) {
    const imported = await call({ op: "db.import", text });
    if (imported.response.status !== "ok") failures.push(imported.response.error);
  }
  for (const patch of bundle.patches) {
    const answer = await call({ op: "patch", address: patch.address, bytes: patch.bytes });
    if (answer.response.status !== "ok") failures.push(`${patch.address}: ${answer.response.error}`);
  }
  if (quiet) return failures.length === 0;
  await afterBytesChanged();
  await refreshProject();
  await refreshFunctions();
  autosave();
  if (failures.length) setStatus("project.restore_partial", { errors: failures.join("; ") }, true);
  else setStatus("project.restored");
  return failures.length === 0;
}

function download(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

$("export-cli").addEventListener("click", async () => {
  if (!app.file) return;
  const exported = await ask({ op: "db.export" });
  download(exported.file_name, new Blob([exported.text], { type: "application/json" }));
  setStatus("project.exported", { file: exported.file_name });
});
$("export-bundle").addEventListener("click", () => {
  if (!app.file) return;
  const name = `${app.file.name}.fission-studio.json`;
  download(name, new Blob([JSON.stringify(currentBundle(), null, 2) + "\n"], { type: "application/json" }));
  setStatus("project.exported", { file: name });
});
$("import-file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file || !app.file) return;
  let read;
  try {
    read = bundles.readProjectFile(await file.text());
  } catch (error) {
    setStatus("project.import_failed", { file: file.name, error: t(error.key ?? "import.unknown", error.params) }, true);
    return;
  }
  if (read.kind === "bundle") {
    if (await restoreBundle(read.bundle)) setStatus("project.imported", { file: file.name });
    return;
  }
  const answer = await call({ op: "db.import", text: read.text });
  if (answer.response.status !== "ok") {
    setStatus("project.import_failed", { file: file.name, error: answer.response.error }, true);
    return;
  }
  await refreshProject();
  await refreshFunctions();
  autosave();
  if (app.current) pick(app.current, { verify: false });
  setStatus("project.imported", { file: file.name });
});

// ── Patches ──────────────────────────────────────────────────────────────────

async function refreshPatches() {
  const listed = await ask({ op: "patches" });
  app.patches = listed.patches;
  app.patchedSha = listed.sha256;
  renderPatches();
  renderFileChip();
}

function renderPatches() {
  const list = $("patch-list");
  list.replaceChildren();
  if (!app.patches.length) list.append(el("li", { class: "empty" }, t("patch.none")));
  for (const p of app.patches) {
    list.append(
      el(
        "li",
        {},
        el("span", { class: "what" }, el("span", { class: "mono" }, `${p.address}  ${p.before} → ${p.after}`)),
        el("button", { type: "button", class: "small-button", onclick: () => unpatch(p) }, t("patch.revert")),
      ),
    );
  }
  $("patch-reset").disabled = app.patches.length === 0;
  $("patch-download").disabled = app.patches.length === 0;
  $("patch-sha").textContent = app.patchedSha && app.patches.length ? t("patch.current_sha", { sha: app.patchedSha }) : "";
  const lines = app.file ? bundles.patchCommands(app.file.name, app.patches.map((p) => ({ address: p.address, bytes: p.after }))) : [];
  $("patch-cli").textContent = lines.length ? lines.join("\n") : t("patch.cli_none");
  $("patch-value").placeholder = patchMode() === "nop" ? t("patch.nop_placeholder") : "31 c0 c3";
}

const patchMode = () => document.querySelector('input[name="patch-mode"]:checked')?.value ?? "bytes";
for (const radio of document.querySelectorAll('input[name="patch-mode"]')) radio.addEventListener("change", renderPatches);

$("patch-apply").addEventListener("click", async () => {
  if (restarting || !app.file) return;
  const address = $("patch-address").value.trim();
  const value = $("patch-value").value.trim();
  if (!address || !value) {
    setStatus("patch.missing", {}, true);
    return;
  }
  const request = { op: "patch", address };
  if (patchMode() === "nop") {
    if (!/^\d+$/.test(value)) {
      setStatus("patch.bad_count", {}, true);
      return;
    }
    request.nop = Number(value);
  } else {
    request.bytes = value;
  }
  const answer = await call(request);
  if (answer.response.status !== "ok") {
    setStatus("patch.failed", { error: answer.response.error }, true);
    return;
  }
  const r = answer.response.result;
  setStatus("patch.applied", { count: r.after.split(" ").length, address: r.address });
  await afterBytesChanged();
});

async function unpatch(p) {
  if (restarting) return;
  const answer = await call({ op: "unpatch", index: p.index });
  if (answer.response.status !== "ok") {
    setStatus("patch.failed", { error: answer.response.error }, true);
    return;
  }
  setStatus("patch.reverted", { address: p.address });
  await afterBytesChanged();
}

$("patch-reset").addEventListener("click", async () => {
  if (restarting || !app.file) return;
  const answer = await call({ op: "reset" });
  if (answer.response.status !== "ok") {
    setStatus("patch.failed", { error: answer.response.error }, true);
    return;
  }
  setStatus("patch.reset_done");
  await afterBytesChanged();
});

// The bytes changed: the module has reloaded the program and closed the
// emulator session. List, decompile and verify again.
async function afterBytesChanged() {
  if (emu.session) {
    resetEmulator();
    setStop("emu.closed_by_patch", {}, "limit");
  }
  await refreshPatches();
  await refreshFunctions();
  autosave();
  if (app.current) await pick(app.current);
}

$("patch-download").addEventListener("click", async () => {
  if (!app.file) return;
  const exported = await ask({ op: "export" });
  const binary = atob(exported.base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  const name = bundles.patchedName(app.file.name);
  download(name, new Blob([bytes], { type: "application/octet-stream" }));
  setStatus("patch.downloaded", { name, sha: exported.sha256.slice(0, 16) });
});

// ── Emulator ─────────────────────────────────────────────────────────────────
// Only Fission's p-code emulator runs the code, inside the module. Every
// control is an existing `emu.*` op; what it answers is shown as it is.

const BUDGET = 1_000_000; // instructions per continue / run-to-return
const emu = { session: false, returnAddress: null, registers: {}, sp: null, pc: null, pcValue: null, stop: null };

function resetEmulator() {
  emu.session = false;
  emu.returnAddress = null;
  emu.registers = {};
  emu.pcValue = null;
  emu.stop = null;
  $("emu-session").hidden = true;
  $("emu-start").textContent = t("emu.start");
  $("emu-start").dataset.i18n = "emu.start";
  $("emu-events").textContent = "";
  renderStop();
  if (view.rows.length) markRows();
}

function renderEmuIntro() {
  $("emu-intro").textContent = t("emu.intro", { budget: BUDGET.toLocaleString(lang) });
}

const littleEndian = (value, bytes) =>
  Array.from({ length: bytes }, (_, i) => ((value >> BigInt(8 * i)) & 0xffn).toString(16).padStart(2, "0")).join("");

// One emulator action at a time: while one runs (a restart is several ops),
// every control is off, so a click cannot interleave with it.
function setBusy(busy) {
  for (const b of document.querySelectorAll("#emu-start, #emu-session .controls button")) b.disabled = busy;
}

async function emuCall(request) {
  const { response } = await call(request);
  for (const event of response.events ?? []) $("emu-events").textContent += JSON.stringify(event) + "\n";
  $("emu-events").scrollTop = $("emu-events").scrollHeight;
  return response;
}

$("emu-start").addEventListener("click", async () => {
  if (restarting || !app.current) return;
  setBusy(true);
  try {
    await startEmulator();
  } finally {
    setBusy(false);
  }
});

async function startEmulator() {
  const f = app.current;
  const mine = selection;
  $("emu-events").textContent = "";
  setStop("emu.starting");
  const created = await emuCall({ op: "emu.create" });
  if (mine !== selection) return;
  if (created.status !== "ok") return showStop(created, "emu.create");
  // The program's entry is where the function returns to: push it as the
  // return address, then point the program counter at the function.
  const entry = BigInt(created.result.pc);
  const regs = (await emuCall({ op: "emu.read_regs" })).result?.registers ?? {};
  const spName = ["rsp", "esp", "sp"].find((n) => n in regs);
  const pcName = ["rip", "eip", "pc"].find((n) => n in regs);
  if (!spName || !pcName) {
    setStop("emu.no_names", {}, "error");
    return;
  }
  const sp = BigInt(regs[spName]) - BigInt(app.pointerBytes);
  const steps = [
    { op: "emu.write_mem", address: hex(sp), bytes: littleEndian(entry, app.pointerBytes) },
    { op: "emu.set_reg", name: spName.toUpperCase(), value: hex(sp) },
    { op: "emu.set_reg", name: pcName.toUpperCase(), value: f.address },
    // The project's breakpoints, as `fission_cli debug` sets them.
    ...(app.project?.breakpoints ?? []).map((address) => ({ op: "emu.set_breakpoint", address })),
  ];
  for (const request of steps) {
    if (mine !== selection) return;
    const answer = await emuCall(request);
    if (answer.status !== "ok" && request.op !== "emu.set_breakpoint") return showStop(answer, request.op);
  }
  if (mine !== selection) return;
  emu.session = true;
  emu.returnAddress = hex(entry);
  emu.sp = spName;
  emu.pc = pcName;
  emu.registers = {};
  $("mem-address").value = hex(sp);
  $("emu-session").hidden = false;
  $("emu-start").textContent = t("emu.restart");
  $("emu-start").dataset.i18n = "emu.restart";
  setStop("emu.at_fn", { fn: f.name, address: f.address, entry: emu.returnAddress });
  await refreshEmu();
}

for (const button of document.querySelectorAll("[data-emu]")) button.addEventListener("click", () => runEmu(button.dataset.emu));

async function runEmu(action) {
  if (restarting || !emu.session) return;
  const mine = selection;
  setBusy(true);
  setStop("emu.running");
  const request =
    action === "return"
      ? { op: "emu.run_until", address: emu.returnAddress, budget: BUDGET }
      : action === "emu.continue"
        ? { op: "emu.continue", budget: BUDGET }
        : { op: action };
  const answer = await emuCall(request).finally(() => setBusy(false));
  if (mine !== selection) return;
  showStop(answer, request.op);
  await refreshEmu();
}

// Keyboard: F10 step over, F11 step, Shift+F11 step back, F5 continue.
document.addEventListener("keydown", (event) => {
  if (!emu.session || event.target.matches("input, textarea, select")) return;
  const action = { F10: "emu.step_over", F11: event.shiftKey ? "emu.reverse_step" : "emu.step", F5: "emu.continue" }[event.key];
  if (!action) return;
  event.preventDefault();
  runEmu(action);
});

$("bp-add").addEventListener("click", async () => {
  const address = $("bp-address").value.trim();
  if (!address || restarting || !emu.session) return;
  setBusy(true);
  const answer = await emuCall({ op: "emu.set_breakpoint", address }).finally(() => setBusy(false));
  if (answer.status === "ok") setStop("emu.bp_ok", { address: answer.result.address });
  else setStop("emu.bp_failed", { error: answer.error }, "error");
});

$("mem-address").addEventListener("change", () => refreshMemory());

const STOP_KEYS = {
  stepped: "stop.stepped",
  returned: "stop.returned",
  exited: "stop.exited",
  halted: "stop.halted",
  "instruction-budget": "stop.budget",
  "no-more-code": "stop.no_code",
  "symbolic-gate": "stop.symbolic",
  interrupted: "stop.interrupted",
};
const SIGNALS = { 11: "SIGSEGV", 7: "SIGBUS", 4: "SIGILL", 8: "SIGFPE", 6: "SIGABRT" };

function showStop(answer, op) {
  if (answer.status !== "ok") {
    setStop("emu.stopped_error", { op, error: answer.error }, "error");
    return;
  }
  const r = answer.result;
  const stop = r.stop ?? "";
  let words = STOP_KEYS[stop] ? [STOP_KEYS[stop], { budget: BUDGET.toLocaleString(lang) }] : null;
  if (stop.startsWith("signal:")) {
    const signal = SIGNALS[stop.slice(7)] ?? `signal ${stop.slice(7)}`;
    words = signal === "SIGSEGV" ? ["stop.segv", {}] : ["stop.signal", { signal }];
  }
  if (stop.startsWith("breakpoint:")) {
    const at = stop.slice(11);
    words = at === emu.returnAddress ? ["stop.returned_entry", { address: at }] : ["stop.bp", { address: at }];
  }
  if (r.pc === emu.returnAddress && op === "emu.run_until") words = ["stop.returned_entry", { address: emu.returnAddress }];
  setStop("stop.line", {
    words: words ?? ["stop.none", {}],
    stop: stop || "none",
    pc: r.pc ?? "",
    step: r.step ?? "",
  }, stop === "instruction-budget" ? "limit" : "");
}

function setStop(key, params = {}, kind = "") {
  emu.stop = { key, params, kind };
  renderStop();
}
function renderStop() {
  const box = $("emu-stop");
  box.textContent = emu.stop ? t(emu.stop.key, emu.stop.params) : "";
  box.className = `stop ${emu.stop?.kind ?? ""}`;
}

async function refreshEmu() {
  const regs = await emuCall({ op: "emu.read_regs" });
  if (regs.status === "ok") showRegisters(regs.result.registers);
  const pc = regs.result?.registers?.[emu.pc];
  emu.pcValue = pc ?? null;
  markRows();
  if (pc) {
    view.rows.find((row) => row.address === pc)?.node.scrollIntoView({ block: "nearest" });
    const disasm = await call({ op: "disasm", address: pc, count: 6 });
    $("emu-disasm").textContent =
      disasm.response.status === "ok"
        ? disasm.response.result
            .map((row, i) => `${i === 0 ? "→" : " "} ${row.address}  ${(row.bytes ?? "").padEnd(20)} ${row.instruction ?? ""}`.trimEnd())
            .join("\n")
        : t("disasm.failed", { address: pc, error: disasm.response.error });
  }
  await refreshMemory();
}

async function refreshMemory() {
  const address = $("mem-address").value.trim();
  if (!address || !emu.session) return;
  const answer = await emuCall({ op: "emu.read_mem", address, size: 64 });
  if (answer.status !== "ok") {
    $("emu-memory").textContent = t("emu.read_failed", { address, error: answer.error });
    return;
  }
  const base = BigInt(answer.result.address);
  const bytes = answer.result.bytes.match(/../g) ?? [];
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const row = bytes.slice(i, i + 16);
    const ascii = row.map((b) => {
      const c = parseInt(b, 16);
      return c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : ".";
    });
    lines.push(`${hex(base + BigInt(i)).padStart(14)}  ${row.join(" ").padEnd(47)}  ${ascii.join("")}`);
  }
  $("emu-memory").textContent = lines.join("\n");
}

const REGISTER_ORDER = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
  "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags", "rflags"];

function showRegisters(registers) {
  const box = $("emu-regs");
  box.replaceChildren();
  const rank = (name) => {
    const i = REGISTER_ORDER.indexOf(name);
    return i < 0 ? REGISTER_ORDER.length : i;
  };
  const names = Object.keys(registers).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  for (const name of names) {
    const value = registers[name];
    const input = el("input", { value, "aria-label": name });
    input.addEventListener("change", async () => {
      const answer = await emuCall({ op: "emu.set_reg", name: name.toUpperCase(), value: input.value.trim() });
      if (answer.status === "ok") setStop("emu.set_ok", { name, value: answer.result.value });
      else setStop("emu.set_failed", { error: answer.error }, "error");
      await refreshEmu();
    });
    const changed = emu.registers[name] !== undefined && emu.registers[name] !== value;
    box.append(el("label", { class: changed ? "changed" : "" }, el("span", {}, name), input));
  }
  emu.registers = { ...registers };
}

applyLanguage();
