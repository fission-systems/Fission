// The studio page: a file in, the function list, `decomp` and `verify` out.
// Every answer is the JSON the fission-wasm module returns, which is the
// payload `fission_cli <command> --json` prints for the same request.

import { headline, TIER_NAMES } from "./verdict.js";
import { decompilable } from "./functions.js";

const $ = (id) => document.getElementById(id);
const status = $("status");

let nextId = 1;
const waiting = new Map();
let moduleReady = false;
let worker = null;
let onModuleReady = () => {};
// The binary as dropped, kept so Cancel can load it into a fresh module.
let lastFile = null;
let loadingFile = false; // open() is between its `load` and its list
let restarting = false; // Cancel is replacing the worker and reloading the file
let fileName = "";
let pointerBytes = 8; // from `info`'s bits, for the return address the emulator pane pushes
let selection = 0; // bumped on every pick, so a late answer for an old pick is dropped

function startWorker() {
  worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  const ready = new Promise((resolve) => (onModuleReady = resolve));
  worker.onmessage = ({ data }) => {
    if (data.log !== undefined) {
      $("log").textContent += data.log + "\n";
    } else if (data.ready) {
      moduleReady = true;
      $("sample").disabled = false;
      onModuleReady(data);
    } else if (data.fatal) {
      setStatus(`The module stopped: ${data.fatal}. Reload the page to start again.`, true);
    } else {
      waiting.get(data.id)?.(data);
      waiting.delete(data.id);
      $("cancel").hidden = restarting || waiting.size === 0;
    }
  };
  return ready;
}

startWorker().then((data) =>
  setStatus(`Fission module loaded (${(data.bytes / 1e6).toFixed(1)} MB). Drop a binary to start.`),
);

// Cancel: the module runs one request at a time on the worker's only thread,
// so the way to stop a long verify or emulator run is to end the worker. A
// fresh one then loads the same file again and lists it, as a drop does.
// Cancelling the load itself stops there instead: loading it again would be
// the same wait. Until the fresh module has the file, the workspace takes no
// clicks (a pick would reach the module before the file), no file can be
// opened, and Cancel is hidden.
$("cancel").addEventListener("click", async () => {
  if (restarting) return;
  restarting = true;
  const stoppedLoad = loadingFile;
  loadingFile = false;
  worker.terminate();
  moduleReady = false;
  selection++; // every pending caller drops its answer
  for (const resolve of waiting.values()) {
    resolve({ response: { status: "error", error: "cancelled" }, raw: "", ms: 0 });
  }
  waiting.clear();
  $("cancel").hidden = true;
  $("sample").disabled = true;
  $("file").disabled = true;
  $("workspace").inert = true;
  if (emu.fn) resetEmulator(emu.fn);
  setStatus("Cancelled. Restarting the Fission module…");
  try {
    await startWorker();
    if (stoppedLoad || !lastFile) {
      const what = stoppedLoad ? `Stopped loading ${lastFile.name}.` : "Cancelled.";
      lastFile = null;
      $("workspace").hidden = true;
      setStatus(`${what} Drop a binary to start.`);
      return;
    }
    await open(lastFile.name, lastFile.bytes.slice(0), { reload: true });
  } finally {
    restarting = false;
    $("workspace").inert = false;
    $("file").disabled = false;
  }
});

// One request; resolves with { response, raw, ms }. `data` is transferred.
// Integers past 2^53 arrive as exact decimal strings (see worker.js).
function call(request, data) {
  const id = nextId++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    $("cancel").hidden = restarting;
    worker.postMessage({ id, request, data }, data ? [data] : []);
  });
}

function setStatus(text, error = false) {
  status.textContent = text;
  status.classList.toggle("error", error);
}

const ms = (t) => (t >= 1000 ? `${(t / 1000).toFixed(1)} s` : `${Math.round(t)} ms`);

// ── Loading a binary ─────────────────────────────────────────────────────────

const MAX_BYTES = 64 * 1024 * 1024;

// `reload`: Cancel is loading the file it had into a fresh module.
async function open(name, buffer, { reload = false } = {}) {
  if (!moduleReady || (restarting && !reload)) {
    setStatus("The Fission module is still loading; try again in a moment.");
    return;
  }
  if (buffer.byteLength > MAX_BYTES) {
    setStatus(`${name} is ${(buffer.byteLength / 1e6).toFixed(0)} MB. This demo takes files up to 64 MB.`, true);
    return;
  }
  const mine = ++selection;
  const note = reload ? "Cancelled; loaded again. " : "";
  fileName = name;
  $("workspace").hidden = true;
  setStatus(`${reload ? "Cancelled. Loading" : "Loading"} ${name} and finding its functions…`);
  lastFile = { name, bytes: buffer.slice(0) };
  loadingFile = !reload; // a reload is not cancellable
  try {
    const loaded = await call({ op: "load", name }, buffer);
    if (mine !== selection) return;
    if (loaded.response.status !== "ok") {
      setStatus(`${note}Fission could not load ${name}: ${loaded.response.error}`, true);
      return;
    }
    const info = loaded.response.result;
    pointerBytes = info.bits === 32 ? 4 : 8;
    const listed = await call({ op: "list" });
    if (mine !== selection) return;
    if (listed.response.status !== "ok") {
      setStatus(`${note}Fission could not list the functions of ${name}: ${listed.response.error}`, true);
      return;
    }
    const functions = listed.response.result.filter(decompilable);
    showFunctions(functions);
    const shape = [info.format, info.arch, info.bits && `${info.bits}-bit`].filter(Boolean).join(", ");
    setStatus(`${note}${name}: ${shape}. ${functions.length} functions, found in ${ms(loaded.ms)}. Pick one.`);
    $("workspace").hidden = false;
    $("function-heading").textContent = "Pick a function";
    $("code").hidden = true;
    $("verify").hidden = true;
    $("emu").hidden = true;
    $("decomp-time").textContent = "";
  } finally {
    if (mine === selection) loadingFile = false;
  }
}

$("file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (file) open(file.name, await file.arrayBuffer());
  event.target.value = "";
});

$("sample").addEventListener("click", async () => {
  const response = await fetch("sample.elf");
  if (!response.ok) {
    setStatus(`Could not fetch the sample: HTTP ${response.status}`, true);
    return;
  }
  open("ground_truth_fixture.elf", await response.arrayBuffer());
});

const drop = $("drop");
for (const type of ["dragenter", "dragover"]) {
  drop.addEventListener(type, (event) => {
    event.preventDefault();
    drop.classList.add("over");
  });
}
for (const type of ["dragleave", "drop"]) {
  drop.addEventListener(type, () => drop.classList.remove("over"));
}
drop.addEventListener("drop", async (event) => {
  event.preventDefault();
  const file = event.dataTransfer.files[0];
  if (file) open(file.name, await file.arrayBuffer());
});

// ── Function list ────────────────────────────────────────────────────────────

function showFunctions(functions) {
  const list = $("functions");
  list.replaceChildren();
  for (const f of functions) {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.address = f.address;
    button.dataset.search = `${f.name} ${f.address}`.toLowerCase();
    const address = document.createElement("span");
    address.className = "addr";
    address.textContent = f.address;
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = f.name;
    button.append(address, name);
    button.addEventListener("click", () => pick(f, button));
    const item = document.createElement("li");
    item.append(button);
    list.append(item);
  }
  $("function-count").textContent = String(functions.length);
  $("filter").value = "";
}

$("filter").addEventListener("input", (event) => {
  const query = event.target.value.trim().toLowerCase();
  for (const button of $("functions").querySelectorAll("button")) {
    button.parentElement.hidden = query !== "" && !button.dataset.search.includes(query);
  }
});

// ── decomp and verify for one function ───────────────────────────────────────

async function pick(f, button) {
  if (restarting) return; // the fresh module has no file yet
  const mine = ++selection;
  for (const other of $("functions").querySelectorAll("button[aria-current]")) {
    other.removeAttribute("aria-current");
  }
  button.setAttribute("aria-current", "true");
  $("function-heading").textContent = `${f.name} at ${f.address}`;
  $("verify").hidden = true;
  resetEmulator(f);
  $("code").hidden = false;
  $("code").textContent = "Decompiling…";
  $("decomp-time").textContent = "";

  const decomp = await call({ op: "decomp", address: f.address });
  if (mine !== selection) return;
  const row = decomp.response.result?.[0];
  $("code").textContent =
    decomp.response.status === "ok"
      ? (row?.code ?? JSON.stringify(decomp.response.result, null, 2))
      : `decomp failed: ${decomp.response.error}`;
  $("decomp-time").textContent = `decomp ${ms(decomp.ms)}`;

  setStatus(`Verifying ${f.name}: running the machine code and the decompiled code in the emulator…`);
  const verify = await call({ op: "verify", address: f.address });
  if (mine !== selection) return;
  $("decomp-time").textContent = `decomp ${ms(decomp.ms)} · verify ${ms(verify.ms)}`;
  setStatus(`${fileName}: ${f.name} decompiled and verified.`);
  showVerify(f, verify);
}

function showVerify(f, { response, raw }) {
  $("verify").hidden = false;
  $("command").textContent = `fission_cli verify ${shellWord(fileName)} --addr ${f.address} --json`;
  $("raw").textContent = response.status === "ok" ? prettyResult(raw) : raw;
  const verdict = $("verdict");
  const rows = $("tier-rows");
  rows.replaceChildren();
  if (response.status !== "ok") {
    verdict.className = "verdict unknown";
    verdict.replaceChildren("Unknown: verify did not run", sub(response.error));
    return;
  }
  const report = response.result;
  const tiers = report.tiers ?? {};

  // The headline weighs every tier (verdict.js): a disagreement anywhere
  // outranks sampled agreement.
  const h = headline(tiers);
  verdict.className = `verdict ${h.kind}`;
  verdict.replaceChildren(h.title, sub(h.detail));

  const names = TIER_NAMES;
  for (const [key, tier] of Object.entries(tiers)) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.textContent = names[key] ?? key;
    const td = document.createElement("td");
    td.append(tierSummary(key, tier));
    tr.append(th, td);
    rows.append(tr);
  }
}

function tierSummary(key, tier) {
  const box = document.createElement("div");
  const head = document.createElement("div");
  const category = document.createElement("strong");
  category.textContent = tier.category;
  head.append(category, " — ", tier.detail ?? "");
  box.append(head);
  const lines = [];
  if (key === "ground_truth" && tier.denominators) {
    const d = tier.denominators;
    lines.push(
      `${d.checked_runs} checked of ${d.planned_runs} planned; ${d.agreed_runs} agreed, ${d.diverged_runs} diverged. ` +
        `${d.native_admissible_runs} of the agreeing runs touched only mapped memory, ${d.synthetic_model_runs} used modelled memory or call stubs.`,
    );
  }
  if (key === "symbolic" && tier.assurance) {
    lines.push(`Assurance: ${tier.assurance.band}.`);
  }
  for (const effect of tier.unresolved_effects ?? []) lines.push(`Not modelled (${effect.kind}): ${effect.description}`);
  for (const assumption of tier.assumptions ?? []) lines.push(`Assumes (${assumption.kind}): ${assumption.description}`);
  for (const line of lines) {
    const p = document.createElement("div");
    p.className = "note";
    p.textContent = line;
    box.append(p);
  }
  return box;
}

function sub(text) {
  const span = document.createElement("span");
  span.className = "sub";
  span.textContent = text ?? "";
  return span;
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
      if (empty) {
        out += c + text[++i];
      } else {
        depth++;
        out += c + newline();
      }
    } else if (c === "}" || c === "]") {
      depth--;
      out += newline() + c;
    } else if (c === ",") {
      out += "," + newline();
    } else if (c === ":") {
      out += ": ";
    } else {
      out += c;
    }
  }
  return out;
}

// ── Emulator pane ────────────────────────────────────────────────────────────
// Only Fission's p-code emulator runs the code, inside the module. Every
// control is an existing `emu.*` op; what it answers is shown as it is.

const BUDGET = 1_000_000; // instructions per continue / run-to-return
const emu = { fn: null, returnAddress: null, registers: {}, sp: null, pc: null };

function resetEmulator(f) {
  emu.fn = f;
  emu.returnAddress = null;
  emu.registers = {};
  $("emu").hidden = false;
  $("emu-session").hidden = true;
  $("emu-start").disabled = false;
  $("emu-start").textContent = "Run this function in the emulator";
  $("emu-events").textContent = "";
  $("emu-stop").textContent = "";
}

const hex = (n) => "0x" + n.toString(16);
const littleEndian = (value, bytes) =>
  Array.from({ length: bytes }, (_, i) => ((value >> BigInt(8 * i)) & 0xffn).toString(16).padStart(2, "0")).join("");

// One emulator action at a time: while one runs (a restart is several ops),
// every control is off, so a click cannot interleave with it.
function setBusy(busy) {
  for (const b of document.querySelectorAll("#emu-start, .controls button, #bp-add")) b.disabled = busy;
}

// One emulator op; its events go to the log, and an error is reported as the
// session's stop rather than thrown.
async function emuCall(request) {
  const { response } = await call(request);
  for (const event of response.events ?? []) $("emu-events").textContent += JSON.stringify(event) + "\n";
  $("emu-events").scrollTop = $("emu-events").scrollHeight;
  return response;
}

$("emu-start").addEventListener("click", async () => {
  if (restarting) return;
  setBusy(true);
  try {
    await start();
  } finally {
    setBusy(false);
  }
});

async function start() {
  const f = emu.fn;
  const mine = selection;
  $("emu-events").textContent = "";
  setStop("Starting the emulator…");
  const created = await emuCall({ op: "emu.create" });
  if (mine !== selection) return;
  if (created.status !== "ok") return showStop(created, "create");
  // The program's entry is where the function returns to: push it as the
  // return address, then point the program counter at the function.
  const entry = BigInt(created.result.pc);
  const regs = (await emuCall({ op: "emu.read_regs" })).result?.registers ?? {};
  const spName = ["rsp", "esp", "sp"].find((n) => n in regs);
  const pcName = ["rip", "eip", "pc"].find((n) => n in regs);
  if (!spName || !pcName) {
    setStop("This page does not know this machine's stack pointer and program counter names.", "error");
    return;
  }
  const sp = BigInt(regs[spName]) - BigInt(pointerBytes);
  const steps = [
    { op: "emu.write_mem", address: hex(sp), bytes: littleEndian(entry, pointerBytes) },
    { op: "emu.set_reg", name: spName.toUpperCase(), value: hex(sp) },
    { op: "emu.set_reg", name: pcName.toUpperCase(), value: f.address },
  ];
  for (const request of steps) {
    // Another function was picked: stop, so these ops cannot land between
    // the ops of the session started for it.
    if (mine !== selection) return;
    const answer = await emuCall(request);
    if (answer.status !== "ok") return showStop(answer, request.op);
  }
  if (mine !== selection) return;
  emu.returnAddress = hex(entry);
  emu.sp = spName;
  emu.pc = pcName;
  emu.registers = {};
  $("mem-address").value = hex(sp);
  $("emu-session").hidden = false;
  $("emu-start").textContent = "Restart at this function";
  setStop(`At ${f.name} (${f.address}). It returns to the program entry, ${emu.returnAddress}.`);
  await refresh();
}

for (const button of document.querySelectorAll("[data-emu]")) {
  button.addEventListener("click", () => run(button.dataset.emu));
}

async function run(action) {
  if (restarting) return;
  const mine = selection;
  setBusy(true);
  setStop("Running…");
  const request =
    action === "return"
      ? { op: "emu.run_until", address: emu.returnAddress, budget: BUDGET }
      : action === "emu.continue"
        ? { op: "emu.continue", budget: BUDGET }
        : { op: action };
  const answer = await emuCall(request).finally(() => setBusy(false));
  if (mine !== selection) return;
  showStop(answer, request.op);
  await refresh();
}

$("bp-add").addEventListener("click", async () => {
  const address = $("bp-address").value.trim();
  if (!address || restarting) return;
  setBusy(true);
  const answer = await emuCall({ op: "emu.set_breakpoint", address }).finally(() => setBusy(false));
  setStop(
    answer.status === "ok" ? `Breakpoint set at ${answer.result.address}.` : `Breakpoint not set: ${answer.error}`,
    answer.status === "ok" ? "" : "error",
  );
});

$("mem-address").addEventListener("change", () => refreshMemory());

// Why the machine stopped, in words, next to the session's own stop reason.
const STOPS = {
  stepped: "Stepped one instruction.",
  returned: "Returned.",
  exited: "The program exited.",
  halted: "The machine halted.",
  "instruction-budget": `Stopped after the per-run budget of ${BUDGET.toLocaleString("en")} instructions. That is a limit of this page, not a crash and not a verdict.`,
  "no-more-code": "Ran out of code to execute.",
  "symbolic-gate": "Stopped at a value the emulator cannot make concrete.",
  interrupted: "Interrupted.",
};

function showStop(answer, op) {
  if (answer.status !== "ok") {
    setStop(
      `The emulator stopped (${op}): ${answer.error}. This is something the emulator does not model or a limit it hit. It is not a crash of your program and not a verdict on the decompiled code.`,
      "error",
    );
    return;
  }
  const r = answer.result;
  const stop = r.stop ?? "";
  let words = STOPS[stop] ?? "";
  if (stop.startsWith("signal:")) {
    const signo = stop.slice(7);
    const name = { 11: "SIGSEGV", 7: "SIGBUS", 4: "SIGILL", 8: "SIGFPE", 6: "SIGABRT" }[signo] ?? `signal ${signo}`;
    words =
      `The program was killed by ${name}` +
      (name === "SIGSEGV" ? ": it touched memory that is not mapped (the arguments are whatever the registers held; edit them and start again)." : ".") +
      " In the emulator, not on your machine; this is not a verdict on the decompiled code." +
      " (The session's process_exited event still carries exit_code 0.)";
  }
  if (stop.startsWith("breakpoint:")) {
    words = stop === `breakpoint:${emu.returnAddress}` ? `Returned to the entry (${emu.returnAddress}).` : `Hit the breakpoint at ${stop.slice(11)}.`;
  }
  if (r.pc === emu.returnAddress && op === "emu.run_until") words = `Returned to the entry (${emu.returnAddress}).`;
  const where = r.pc ? ` pc ${r.pc}` : "";
  const count = r.step !== undefined && r.step !== null ? `, instruction ${r.step}` : "";
  setStop(`${words}${words ? " " : ""}[stop: ${stop || "none"}${where}${count}]`, stop === "instruction-budget" ? "limit" : "");
}

function setStop(text, kind = "") {
  const box = $("emu-stop");
  box.textContent = text;
  box.className = `stop ${kind}`;
}

async function refresh() {
  const regs = await emuCall({ op: "emu.read_regs" });
  if (regs.status === "ok") showRegisters(regs.result.registers);
  const pc = regs.result?.registers?.[emu.pc];
  if (pc) {
    const disasm = await call({ op: "disasm", address: pc, count: 6 });
    $("emu-disasm").textContent =
      disasm.response.status === "ok"
        ? disasm.response.result
            .map((row, i) => `${i === 0 ? "→" : " "} ${row.address}  ${(row.bytes ?? "").padEnd(20)} ${row.instruction ?? ""}`.trimEnd())
            .join("\n")
        : `no disassembly at ${pc}: ${disasm.response.error}`;
  }
  await refreshMemory();
}

async function refreshMemory() {
  const address = $("mem-address").value.trim();
  if (!address) return;
  const answer = await emuCall({ op: "emu.read_mem", address, size: 64 });
  if (answer.status !== "ok") {
    $("emu-memory").textContent = `cannot read ${address}: ${answer.error}`;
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
    const label = document.createElement("label");
    if (emu.registers[name] !== undefined && emu.registers[name] !== value) label.className = "changed";
    const span = document.createElement("span");
    span.textContent = name;
    const input = document.createElement("input");
    input.value = value;
    input.setAttribute("aria-label", name);
    input.addEventListener("change", async () => {
      const answer = await emuCall({ op: "emu.set_reg", name: name.toUpperCase(), value: input.value.trim() });
      setStop(answer.status === "ok" ? `Set ${name} to ${answer.result.value}.` : `Not set: ${answer.error}`, answer.status === "ok" ? "" : "error");
      await refresh();
    });
    label.append(span, input);
    box.append(label);
  }
  emu.registers = { ...registers };
}
